#include "vault.hpp"
#include "logger.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <algorithm>

#if defined(__has_include)
#  if __has_include(<linux/openat2.h>)
#    include <linux/openat2.h>
#  else
struct open_how { uint64_t flags; uint64_t mode; uint64_t resolve; };
#    ifndef RESOLVE_NO_MAGICLINKS
#      define RESOLVE_NO_MAGICLINKS 0x02
#    endif
#    ifndef RESOLVE_NO_SYMLINKS
#      define RESOLVE_NO_SYMLINKS 0x04
#    endif
#    ifndef RESOLVE_BENEATH
#      define RESOLVE_BENEATH 0x08
#    endif
#  endif
#else
struct open_how { uint64_t flags; uint64_t mode; uint64_t resolve; };
#  ifndef RESOLVE_NO_MAGICLINKS
#    define RESOLVE_NO_MAGICLINKS 0x02
#  endif
#  ifndef RESOLVE_NO_SYMLINKS
#    define RESOLVE_NO_SYMLINKS 0x04
#  endif
#  ifndef RESOLVE_BENEATH
#    define RESOLVE_BENEATH 0x08
#  endif
#endif

namespace fs = std::filesystem;

namespace {
constexpr const char* HMAC_PREFIX = "hmac-sha256:";
constexpr size_t MAX_VAULT_FILE_BYTES = 64 * 1024 * 1024;

bool isValidHexSha256(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::string trimLine(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) ++start;
    return s.substr(start);
}

std::string hexEncode(const unsigned char* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return oss.str();
}

bool readAllFromFd(int fd, std::string& out, size_t maxBytes) {
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > maxBytes) return false;
    out.clear();
    out.reserve(static_cast<size_t>(st.st_size));
    char buffer[8192];
    ssize_t n = 0;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0) {
        out.append(buffer, static_cast<size_t>(n));
        if (out.size() > maxBytes) return false;
    }
    return n == 0;
}

void fsyncParentDir(const fs::path& filePath) {
    fs::path parent = filePath.parent_path();
    if (parent.empty()) return;
    int dirFd = open(parent.c_str(), O_RDONLY | O_DIRECTORY);
    if (dirFd >= 0) {
        fsync(dirFd);
        close(dirFd);
    }
}
} // namespace

std::string Vault::normalizeDir(const std::string& path) {
    if (path.empty()) return "";
    std::error_code ec;
    fs::path abs = fs::absolute(fs::path(path), ec);
    if (ec) {
        return fs::path(path).lexically_normal().string();
    }
    fs::path canon = fs::weakly_canonical(abs, ec);
    std::string res = (ec ? abs : canon).lexically_normal().string();
    while (res.size() > 1 && res.back() == '/') {
        res.pop_back();
    }
    return res;
}

std::string Vault::normalizeNoFollow(const std::string& path) {
    if (path.empty()) return "";
    fs::path p(path);
    fs::path fname = p.filename();
    if (fname.empty() || fname == ".") {
        return normalizeDir(path);
    }
    std::string parentNorm = p.has_parent_path() ? normalizeDir(p.parent_path().string()) : normalizeDir(".");
    return (fs::path(parentNorm) / fname).lexically_normal().string();
}

bool Vault::isPathUnder(const std::string& child, const std::string& parent) {
    if (child.empty() || parent.empty()) return false;
    if (child == parent) return true;
    std::string prefix = parent;
    if (prefix.back() != '/') prefix += '/';
    return child.rfind(prefix, 0) == 0;
}

Vault::Vault(const std::string& vaultStorageDir, bool createIfMissing) : vaultDir_(vaultStorageDir) {
    std::error_code ec;
    if (createIfMissing) {
        if (!fs::exists(vaultDir_, ec)) {
            fs::create_directories(vaultDir_, ec);
        }
        chmod(vaultDir_.c_str(), 0700);
    }
    vaultAbsDir_ = normalizeDir(vaultDir_);
}

Vault::~Vault() {
    if (lockFd_ >= 0) {
        flock(lockFd_, LOCK_UN);
        close(lockFd_);
        lockFd_ = -1;
    }
}

bool Vault::acquireLock() {
    if (lockFd_ >= 0) return true;
    std::string lockPath = (fs::path(vaultAbsDir_) / ".phoenix.lock").string();
    lockFd_ = open(lockPath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lockFd_ < 0) {
        Logger::critical("Cannot open vault lock file: " + lockPath);
        return false;
    }
    if (flock(lockFd_, LOCK_EX | LOCK_NB) != 0) {
        Logger::critical("Another Phoenix-Linux instance is already using vault: " + vaultAbsDir_);
        close(lockFd_);
        lockFd_ = -1;
        return false;
    }
    return true;
}

bool Vault::isInsideVault(const std::string& path) const {
    return isPathUnder(normalizeNoFollow(path), vaultAbsDir_);
}

bool Vault::conflictsWithVault(const std::string& monitoredDir) const {
    std::string normMon = normalizeDir(monitoredDir);
    return isPathUnder(normMon, vaultAbsDir_) || isPathUnder(vaultAbsDir_, normMon);
}

std::string Vault::calculateSHA256FromFd(int fd) {
    if (fd < 0) return "";
    if (lseek(fd, 0, SEEK_SET) < 0) return "";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    char buffer[8192];
    ssize_t bytesRead = 0;
    while ((bytesRead = read(fd, buffer, sizeof(buffer))) > 0) {
        EVP_DigestUpdate(ctx, buffer, static_cast<size_t>(bytesRead));
    }
    if (bytesRead < 0) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int lengthOfHash = 0;
    if (EVP_DigestFinal_ex(ctx, hash, &lengthOfHash) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }
    EVP_MD_CTX_free(ctx);

    std::stringstream ss;
    for (unsigned int i = 0; i < lengthOfHash; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    }
    return ss.str();
}

std::string Vault::calculateSHA256(const std::string& filepath) {
    int fd = open(filepath.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return "";
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return "";
    }
    std::string digest = calculateSHA256FromFd(fd);
    close(fd);
    return digest;
}

bool Vault::captureMetadata(const std::string& filepath, FileMetadata& outMeta) {
    // O_NONBLOCK avoids blocking on FIFOs; fstat makes sure it is a regular file
    int fd = open(filepath.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }

    outMeta.path = normalizeNoFollow(filepath);
    outMeta.permissions = st.st_mode & 07777;
    outMeta.uid = st.st_uid;
    outMeta.gid = st.st_gid;
    outMeta.inode = static_cast<uint64_t>(st.st_ino);
    outMeta.dev = static_cast<uint64_t>(st.st_dev);
    outMeta.nlink = static_cast<uint64_t>(st.st_nlink);
    outMeta.sha256 = calculateSHA256FromFd(fd);
    close(fd);

    return !outMeta.sha256.empty();
}

bool Vault::openat2Available() {
#ifdef SYS_openat2
    if (const char* disable = std::getenv("PHOENIX_DISABLE_OPENAT2")) {
        if (disable[0] == '1' && disable[1] == '\0') {
            return false;
        }
    }
    static std::atomic<int> state{-1};
    int cached = state.load(std::memory_order_relaxed);
    if (cached != -1) return cached == 1;

    bool available = false;
    int rootFd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rootFd >= 0) {
        struct open_how how {};
        how.flags = static_cast<uint64_t>(O_RDONLY | O_CLOEXEC);
        how.mode = 0;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
        long fd = syscall(SYS_openat2, rootFd, ".", &how, sizeof(how));
        if (fd >= 0) {
            close(static_cast<int>(fd));
            available = true;
        }
        close(rootFd);
    }
    state.store(available ? 1 : 0, std::memory_order_relaxed);
    return available;
#else
    return false;
#endif
}

int Vault::openBeneath(const std::string& rootDir, const std::string& targetPath, int flags, mode_t mode) {
    std::string normRoot = normalizeDir(rootDir);
    std::string normTarget = normalizeNoFollow(targetPath);
    if (normRoot.empty() || !isPathUnder(normTarget, normRoot)) {
        errno = EPERM;
        return -1;
    }

    std::string rel = normTarget.substr(normRoot.size());
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    if (rel.empty()) rel = ".";

    int rootFd = open(normRoot.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFd < 0) return -1;

#ifdef SYS_openat2
    if (openat2Available()) {
        struct open_how how {};
        how.flags = static_cast<uint64_t>(flags | O_CLOEXEC | O_NOFOLLOW);
        how.mode = static_cast<uint64_t>(mode);
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
        long res = syscall(SYS_openat2, rootFd, rel.c_str(), &how, sizeof(how));
        if (res >= 0) {
            close(rootFd);
            return static_cast<int>(res);
        }
        if (errno != ENOSYS && errno != EINVAL) {
            int savedErrno = errno;
            close(rootFd);
            errno = savedErrno;
            return -1;
        }
        // Old kernel or unsupported flags, use the walk below.
    }
#endif

    // Fallback for kernels without openat2: walk each component with
    // openat(O_NOFOLLOW | O_DIRECTORY) so symlinks in the middle of the path
    // cannot escape the root.
    if (rel == ".") {
        int dirFd = openat(rootFd, ".", flags | O_CLOEXEC, mode);
        int savedErrno = errno;
        close(rootFd);
        errno = savedErrno;
        return dirFd;
    }

    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= rel.size()) {
        size_t slash = rel.find('/', start);
        std::string part = (slash == std::string::npos)
            ? rel.substr(start)
            : rel.substr(start, slash - start);
        if (!part.empty()) {
            if (part == "." || part == "..") {
                close(rootFd);
                errno = EPERM;
                return -1;
            }
            parts.push_back(std::move(part));
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    if (parts.empty()) {
        close(rootFd);
        errno = EPERM;
        return -1;
    }

    int curFd = rootFd;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        int nextFd = openat(curFd, parts[i].c_str(),
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int savedErrno = errno;
        close(curFd);
        if (nextFd < 0) {
            errno = savedErrno;
            return -1;
        }
        curFd = nextFd;
    }

    int fd = openat(curFd, parts.back().c_str(), flags | O_CLOEXEC | O_NOFOLLOW, mode);
    int savedErrno = errno;
    close(curFd);
    errno = savedErrno;
    return fd;
}

int Vault::openMonitoredFile(const std::string& filepath, int flags, mode_t mode) const {
    std::string normPath = normalizeNoFollow(filepath);
    for (const auto& root : monitoredRoots_) {
        if (isPathUnder(normPath, root)) {
            return openBeneath(root, normPath, flags, mode);
        }
    }
    if (monitoredRoots_.empty()) {
        return open(normPath.c_str(), flags | O_CLOEXEC | O_NOFOLLOW, mode);
    }
    errno = EPERM;
    return -1;
}

int Vault::openVaultFile(const std::string& filepath, int flags, mode_t mode) const {
    return openBeneath(vaultAbsDir_, filepath, flags, mode);
}

bool Vault::ensureMonitoredDirectory(const std::string& dirPath) const {
    std::string normDir = normalizeNoFollow(dirPath);
    if (normDir.empty()) {
        errno = EINVAL;
        return false;
    }

    const std::string* matchedRoot = nullptr;
    for (const auto& root : monitoredRoots_) {
        if (isPathUnder(normDir, root)) {
            matchedRoot = &root;
            break;
        }
    }
    if (!matchedRoot) {
        errno = EPERM;
        return false;
    }

    std::string rel = normDir.substr(matchedRoot->size());
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    if (rel.empty()) return true;

    int rootFd = open(matchedRoot->c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFd < 0) return false;

    int curFd = rootFd;
    bool ok = true;
    size_t start = 0;
    while (start <= rel.size()) {
        size_t slash = rel.find('/', start);
        std::string part = (slash == std::string::npos)
            ? rel.substr(start)
            : rel.substr(start, slash - start);
        if (!part.empty()) {
            if (part == "." || part == "..") {
                errno = EPERM;
                ok = false;
                break;
            }
            if (mkdirat(curFd, part.c_str(), 0755) != 0 && errno != EEXIST) {
                ok = false;
                break;
            }
            int nextFd = openat(curFd, part.c_str(),
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nextFd < 0) {
                ok = false;
                break;
            }
            close(curFd);
            curFd = nextFd;
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }

    int savedErrno = errno;
    close(curFd);
    if (!ok) {
        errno = savedErrno;
        return false;
    }
    return true;
}

void Vault::getHashCacheStats(uint64_t& hits, uint64_t& misses) const {
    hits = hashCacheHits_.load();
    misses = hashCacheMisses_.load();
}

bool Vault::captureMetadataCached(const std::string& filepath, FileMetadata& outMeta) const {
    std::string normPath = normalizeNoFollow(filepath);
    int fd = openMonitoredFile(normPath, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return false;

    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }

    outMeta.path = normPath;
    outMeta.permissions = st.st_mode & 07777;
    outMeta.uid = st.st_uid;
    outMeta.gid = st.st_gid;
    outMeta.inode = static_cast<uint64_t>(st.st_ino);
    outMeta.dev = static_cast<uint64_t>(st.st_dev);
    outMeta.nlink = static_cast<uint64_t>(st.st_nlink);

    bool cacheHit = false;
    {
        std::lock_guard<std::mutex> lock(hashCacheMutex_);
        auto it = hashCache_.find(normPath);
        if (it != hashCache_.end()) {
            const auto& c = it->second;
            if (c.dev == outMeta.dev && c.ino == outMeta.inode &&
                c.size == static_cast<uint64_t>(st.st_size) &&
                c.mtimeSec == static_cast<int64_t>(st.st_mtim.tv_sec) &&
                c.mtimeNsec == static_cast<int64_t>(st.st_mtim.tv_nsec) &&
                c.ctimeSec == static_cast<int64_t>(st.st_ctim.tv_sec) &&
                c.ctimeNsec == static_cast<int64_t>(st.st_ctim.tv_nsec)) {
                outMeta.sha256 = c.sha256;
                cacheHit = true;
            }
        }
    }

    if (cacheHit) {
        hashCacheHits_.fetch_add(1);
        close(fd);
        return !outMeta.sha256.empty();
    }

    hashCacheMisses_.fetch_add(1);
    outMeta.sha256 = calculateSHA256FromFd(fd);
    close(fd);
    if (outMeta.sha256.empty()) return false;

    CachedHash entry;
    entry.dev = outMeta.dev;
    entry.ino = outMeta.inode;
    entry.size = static_cast<uint64_t>(st.st_size);
    entry.mtimeSec = static_cast<int64_t>(st.st_mtim.tv_sec);
    entry.mtimeNsec = static_cast<int64_t>(st.st_mtim.tv_nsec);
    entry.ctimeSec = static_cast<int64_t>(st.st_ctim.tv_sec);
    entry.ctimeNsec = static_cast<int64_t>(st.st_ctim.tv_nsec);
    entry.sha256 = outMeta.sha256;
    {
        std::lock_guard<std::mutex> lock(hashCacheMutex_);
        hashCache_[normPath] = std::move(entry);
    }
    return true;
}

std::string Vault::getVaultBackupPath(const std::string& originalPath) const {
    std::string cleanPath = normalizeNoFollow(originalPath);
    if (!cleanPath.empty() && cleanPath.front() == '/') {
        cleanPath = cleanPath.substr(1);
    }
    return (fs::path(vaultAbsDir_) / "snapshots" / cleanPath).string();
}

bool Vault::createSnapshot(const std::string& sourceFile) {
    int srcFd = openMonitoredFile(sourceFile, O_RDONLY | O_NONBLOCK);
    if (srcFd < 0) return false;

    struct stat st;
    if (fstat(srcFd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(srcFd);
        return false;
    }

    std::string backupTarget = getVaultBackupPath(sourceFile);
    fs::path targetDir = fs::path(backupTarget).parent_path();

    std::error_code ec;
    if (!fs::exists(targetDir, ec)) {
        fs::create_directories(targetDir, ec);
        if (ec) {
            close(srcFd);
            Logger::critical("Failed to create vault directory " + targetDir.string() + ": " + ec.message());
            return false;
        }
    }
    // Keep every directory under the vault private (0700)
    for (fs::path p = targetDir; !p.empty(); p = p.parent_path()) {
        chmod(p.c_str(), 0700);
        if (p == fs::path(vaultAbsDir_)) break;
    }

    std::string tmpBackup = backupTarget + ".tmp";
    int dstFd = openVaultFile(tmpBackup, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (dstFd < 0) {
        close(srcFd);
        Logger::critical("Failed to open vault snapshot staging file " + tmpBackup);
        return false;
    }
    fchmod(dstFd, 0600);

    char buffer[8192];
    ssize_t n = 0;
    bool ok = true;
    while ((n = read(srcFd, buffer, sizeof(buffer))) > 0) {
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(dstFd, buffer + written, static_cast<size_t>(n - written));
            if (w <= 0) {
                ok = false;
                break;
            }
            written += w;
        }
        if (!ok) break;
    }
    if (n < 0) ok = false;

    if (ok) {
        fsync(dstFd);
    }
    close(dstFd);
    close(srcFd);

    if (!ok) {
        unlink(tmpBackup.c_str());
        return false;
    }

    if (rename(tmpBackup.c_str(), backupTarget.c_str()) != 0) {
        unlink(tmpBackup.c_str());
        return false;
    }
    fsyncParentDir(backupTarget);
    return true;
}

bool Vault::ensureHmacKey() const {
    if (!hmacKey_.empty()) return true;

    std::string keyPath = (fs::path(vaultAbsDir_) / ".baseline.key").string();
    struct stat st {};
    if (lstat(keyPath.c_str(), &st) == 0) {
        return loadHmacKey();
    }

    unsigned char key[32];
    if (RAND_bytes(key, sizeof(key)) != 1) {
        Logger::critical("Failed to generate random HMAC baseline key.");
        return false;
    }

    std::string tmpPath = keyPath + ".tmp";
    int fd = openVaultFile(tmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        Logger::critical("Failed to create HMAC key staging file: " + tmpPath);
        return false;
    }
    fchmod(fd, 0600);
    size_t written = 0;
    while (written < sizeof(key)) {
        ssize_t w = write(fd, key + written, sizeof(key) - written);
        if (w <= 0) {
            close(fd);
            unlink(tmpPath.c_str());
            Logger::critical("Failed to write HMAC baseline key.");
            return false;
        }
        written += static_cast<size_t>(w);
    }
    fsync(fd);
    close(fd);

    if (rename(tmpPath.c_str(), keyPath.c_str()) != 0) {
        unlink(tmpPath.c_str());
        Logger::critical("Failed to atomically install HMAC baseline key.");
        return false;
    }
    fsyncParentDir(keyPath);
    hmacKey_.assign(key, key + sizeof(key));
    return true;
}

bool Vault::loadHmacKey() const {
    if (!hmacKey_.empty()) return true;
    std::string keyPath = (fs::path(vaultAbsDir_) / ".baseline.key").string();
    int fd = openVaultFile(keyPath, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        Logger::critical("BASELINE KEY TAMPER DETECTED: Cannot open .baseline.key!");
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 32) {
        close(fd);
        Logger::critical("BASELINE KEY TAMPER DETECTED: .baseline.key is malformed!");
        return false;
    }
    std::vector<unsigned char> key(32);
    size_t total = 0;
    while (total < key.size()) {
        ssize_t n = read(fd, key.data() + total, key.size() - total);
        if (n <= 0) {
            close(fd);
            Logger::critical("BASELINE KEY TAMPER DETECTED: Cannot read .baseline.key!");
            return false;
        }
        total += static_cast<size_t>(n);
    }
    close(fd);
    hmacKey_ = std::move(key);
    return true;
}

std::string Vault::computeHmac(const std::string& data) const {
    if (hmacKey_.empty()) return "";
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int macLen = 0;
    if (!HMAC(EVP_sha256(), hmacKey_.data(), static_cast<int>(hmacKey_.size()),
              reinterpret_cast<const unsigned char*>(data.data()), data.size(),
              mac, &macLen)) {
        return "";
    }
    return hexEncode(mac, macLen);
}

bool Vault::saveBaselineDb() const {
    if (!ensureHmacKey()) return false;

    std::string dbPath = (fs::path(vaultAbsDir_) / ".baseline.db").string();
    std::string tmpPath = dbPath + ".tmp";
    std::string sigPath = (fs::path(vaultAbsDir_) / ".baseline.sha256").string();
    std::string tmpSigPath = sigPath + ".tmp";

    std::ostringstream oss;
    for (const auto& [path, meta] : baselineDatabase_) {
        oss << path << "\t" << meta.sha256 << "\t"
            << std::oct << meta.permissions << std::dec << "\t"
            << meta.uid << "\t" << meta.gid << "\t" << meta.nlink << "\n";
    }
    std::string data = oss.str();

    int fd = openVaultFile(tmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    fchmod(fd, 0600);

    size_t totalWritten = 0;
    while (totalWritten < data.size()) {
        ssize_t w = write(fd, data.data() + totalWritten, data.size() - totalWritten);
        if (w <= 0) {
            close(fd);
            unlink(tmpPath.c_str());
            return false;
        }
        totalWritten += static_cast<size_t>(w);
    }
    fsync(fd);
    close(fd);

    if (rename(tmpPath.c_str(), dbPath.c_str()) != 0) {
        unlink(tmpPath.c_str());
        return false;
    }
    fsyncParentDir(dbPath);

    std::string mac = computeHmac(data);
    if (!isValidHexSha256(mac)) return false;

    int sigFd = openVaultFile(tmpSigPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (sigFd < 0) return false;
    fchmod(sigFd, 0600);
    std::string sigLine = std::string(HMAC_PREFIX) + mac + "\n";
    ssize_t sw = write(sigFd, sigLine.data(), sigLine.size());
    fsync(sigFd);
    close(sigFd);
    if (sw != static_cast<ssize_t>(sigLine.size())) {
        unlink(tmpSigPath.c_str());
        return false;
    }
    if (rename(tmpSigPath.c_str(), sigPath.c_str()) != 0) {
        unlink(tmpSigPath.c_str());
        return false;
    }
    fsyncParentDir(sigPath);
    return true;
}

BaselineLoadStatus Vault::loadBaselineDb() {
    std::string dbPath = (fs::path(vaultAbsDir_) / ".baseline.db").string();
    std::string sigPath = (fs::path(vaultAbsDir_) / ".baseline.sha256").string();
    std::string keyPath = (fs::path(vaultAbsDir_) / ".baseline.key").string();

    bool dbExists = fs::exists(dbPath);
    bool sigExists = fs::exists(sigPath);
    if (!dbExists && !sigExists) {
        return BaselineLoadStatus::NOT_FOUND;
    }
    if (!dbExists || !sigExists) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Missing .baseline.db or .baseline.sha256!");
        return BaselineLoadStatus::CORRUPTED;
    }
    if (!fs::exists(keyPath)) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Missing HMAC key file .baseline.key!");
        return BaselineLoadStatus::CORRUPTED;
    }
    if (!loadHmacKey()) {
        return BaselineLoadStatus::CORRUPTED;
    }

    int sigFd = openVaultFile(sigPath, O_RDONLY | O_NONBLOCK);
    if (sigFd < 0) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Signature file unreadable!");
        return BaselineLoadStatus::CORRUPTED;
    }
    std::string sigContent;
    bool sigReadOk = readAllFromFd(sigFd, sigContent, 4096);
    close(sigFd);
    if (!sigReadOk) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Signature file malformed!");
        return BaselineLoadStatus::CORRUPTED;
    }
    sigContent = trimLine(sigContent);
    if (sigContent.rfind(HMAC_PREFIX, 0) != 0) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Signature is not an HMAC-SHA256 signature!");
        return BaselineLoadStatus::CORRUPTED;
    }
    std::string expectedMac = sigContent.substr(std::strlen(HMAC_PREFIX));
    if (!isValidHexSha256(expectedMac)) {
        Logger::critical("BASELINE DB TAMPER DETECTED: HMAC signature malformed!");
        return BaselineLoadStatus::CORRUPTED;
    }

    int dbFd = openVaultFile(dbPath, O_RDONLY | O_NONBLOCK);
    if (dbFd < 0) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Cannot open .baseline.db!");
        return BaselineLoadStatus::CORRUPTED;
    }
    std::string dbContent;
    bool dbReadOk = readAllFromFd(dbFd, dbContent, MAX_VAULT_FILE_BYTES);
    close(dbFd);
    if (!dbReadOk) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Cannot read .baseline.db!");
        return BaselineLoadStatus::CORRUPTED;
    }

    std::string actualMac = computeHmac(dbContent);
    if (!isValidHexSha256(actualMac) ||
        CRYPTO_memcmp(actualMac.data(), expectedMac.data(), 64) != 0) {
        Logger::critical("BASELINE DB TAMPER DETECTED: HMAC-SHA256 verification failed!");
        return BaselineLoadStatus::CORRUPTED;
    }

    std::unordered_map<std::string, FileMetadata> loaded;
    std::istringstream dbIn(dbContent);
    std::string line;
    while (std::getline(dbIn, line)) {
        if (line.empty()) continue;
        std::istringstream iss(line);
        FileMetadata meta;
        std::string permOct;
        std::string nlinkStr;
        if (!std::getline(iss, meta.path, '\t') ||
            !std::getline(iss, meta.sha256, '\t') ||
            !std::getline(iss, permOct, '\t') ||
            !(iss >> meta.uid) ||
            !(iss.ignore(1) && (iss >> meta.gid)) ||
            !(iss.ignore(1) && std::getline(iss, nlinkStr))) {
            Logger::critical("BASELINE DB CORRUPTED: Malformed record line.");
            return BaselineLoadStatus::CORRUPTED;
        }
        if (meta.path.empty() || meta.path.front() != '/' || !isValidHexSha256(meta.sha256)) {
            Logger::critical("BASELINE DB CORRUPTED: Invalid path or hash format.");
            return BaselineLoadStatus::CORRUPTED;
        }
        try {
            meta.permissions = static_cast<mode_t>(std::stoul(permOct, nullptr, 8));
            meta.nlink = static_cast<uint64_t>(std::stoull(nlinkStr));
        } catch (...) {
            Logger::critical("BASELINE DB CORRUPTED: Invalid permission or link-count field.");
            return BaselineLoadStatus::CORRUPTED;
        }
        loaded[meta.path] = meta;
    }

    baselineDatabase_ = std::move(loaded);
    Logger::info("Loaded persisted baseline DB (" + std::to_string(baselineDatabase_.size()) + " entries verified with HMAC-SHA256).");
    return BaselineLoadStatus::OK;
}

void Vault::clearBaseline() {
    baselineDatabase_.clear();
    std::lock_guard<std::mutex> lock(hashCacheMutex_);
    hashCache_.clear();
}

bool Vault::initializeBaseline(const std::string& targetDir, bool allowNewFiles) {
    std::string rawTarget = targetDir;
    while (rawTarget.size() > 1 && rawTarget.back() == '/') {
        rawTarget.pop_back();
    }
    std::string lexicalTarget = normalizeNoFollow(rawTarget);

    // Check the root itself before normalizeDir() follows anything. If it was
    // deleted or replaced by a file/FIFO/symlink while the daemon was stopped,
    // remove the bad entry and recreate the directory.
    struct stat rootSt {};
    bool lexicalExists = (lstat(lexicalTarget.c_str(), &rootSt) == 0);
    if (!allowNewFiles && hasBaselinesUnderDir(lexicalTarget) &&
        (!lexicalExists || !S_ISDIR(rootSt.st_mode))) {
        if (!lexicalExists) {
            Logger::critical("MONITORED ROOT MISSING OFFLINE: Recreating " + lexicalTarget + " for self-healing...");
        } else if (S_ISLNK(rootSt.st_mode)) {
            Logger::critical("OFFLINE MONITORED ROOT SYMLINK SWAP DETECTED: Healing " + lexicalTarget);
        } else {
            Logger::critical("OFFLINE MONITORED ROOT REPLACED WITH NON-DIRECTORY: Healing " + lexicalTarget);
        }

        if (lexicalExists && !S_ISDIR(rootSt.st_mode)) {
            if (unlink(lexicalTarget.c_str()) != 0) {
                Logger::critical("Failed to remove replaced monitored root: " + lexicalTarget);
                return false;
            }
        }
        std::error_code ec;
        fs::create_directories(lexicalTarget, ec);
        if (ec) {
            Logger::critical("Failed to recreate monitored root " + lexicalTarget + ": " + ec.message());
            return false;
        }
    }

    std::string normTarget = normalizeDir(targetDir);
    if (conflictsWithVault(normTarget)) {
        Logger::critical("Vault directory (" + vaultAbsDir_ + ") cannot overlap with monitored directory: " + normTarget);
        return false;
    }

    if (!fs::exists(normTarget) || !fs::is_directory(normTarget)) {
        if (!allowNewFiles && hasBaselinesUnderDir(normTarget)) {
            Logger::critical("MONITORED ROOT MISSING OFFLINE: Recreating " + normTarget + " for self-healing...");
            std::error_code ec;
            if (!fs::create_directories(normTarget, ec) && ec) {
                Logger::critical("Failed to recreate monitored root " + normTarget + ": " + ec.message());
                return false;
            }
        } else {
            Logger::critical("Target directory does not exist: " + targetDir);
            return false;
        }
    }

    if (std::find(monitoredRoots_.begin(), monitoredRoots_.end(), normTarget) == monitoredRoots_.end()) {
        monitoredRoots_.push_back(normTarget);
    }

    Logger::info("Scanning Security Baseline for: " + normTarget);
    size_t added = 0;

    try {
        for (const auto& entry : fs::recursive_directory_iterator(
                 normTarget, fs::directory_options::skip_permission_denied)) {
            std::string entryPath = normalizeNoFollow(entry.path().string());
            if (isInsideVault(entryPath)) continue;

            if (entry.is_symlink()) {
                if (!allowNewFiles) {
                    if (hasBaselinesUnderDir(entryPath)) {
                        Logger::critical("OFFLINE DIRECTORY SYMLINK SWAP DETECTED: Removing " + entryPath + " for restoration");
                        unlink(entryPath.c_str());
                    } else if (baselineDatabase_.find(entryPath) == baselineDatabase_.end()) {
                        Logger::warn("UNTRACKED SYMLINK DETECTED (offline drop): " + entryPath);
                    }
                }
                continue;
            }

            // A directory that contained protected files was replaced by a regular file
            // or special file while the daemon was stopped. Remove it so reconcile can
            // recreate the directory and restore the children.
            if (!allowNewFiles && !entry.is_directory() && hasBaselinesUnderDir(entryPath)) {
                Logger::critical("OFFLINE DIRECTORY REPLACED BY NON-DIRECTORY: Removing " + entryPath + " for restoration");
                unlink(entryPath.c_str());
                continue;
            }

            if (entry.is_regular_file()) {
                if (baselineDatabase_.find(entryPath) != baselineDatabase_.end()) {
                    continue; // already tracked
                }
                if (!allowNewFiles) {
                    Logger::warn("UNTRACKED FILE DETECTED (offline drop, NOT added to baseline): " + entryPath);
                    continue;
                }
                FileMetadata meta;
                if (captureMetadataCached(entryPath, meta)) {
                    if (!createSnapshot(entryPath)) {
                        Logger::critical("Failed to snapshot " + entryPath + "; aborting baseline registration.");
                        return false;
                    }
                    baselineDatabase_[entryPath] = meta;
                    added++;
                    Logger::info("  [Baseline Recorded] " + entryPath + " | Hash: " + meta.sha256.substr(0, 8) + "...");
                }
            } else if (!entry.is_directory()) {
                if (baselineDatabase_.find(entryPath) == baselineDatabase_.end() && !allowNewFiles) {
                    Logger::warn("UNTRACKED SPECIAL FILE DETECTED (offline drop): " + entryPath);
                }
            }
        }
    } catch (const std::exception& e) {
        Logger::critical("Baseline scan error: " + std::string(e.what()));
        return false;
    }

    if (allowNewFiles) {
        if (!saveBaselineDb()) {
            Logger::critical("Failed to persist baseline database to disk!");
            return false;
        }
    }
    Logger::success("Baseline ready (" + std::to_string(baselineDatabase_.size()) + " protected files, " + std::to_string(added) + " newly registered).");
    return true;
}

bool Vault::verifyBackupIntegrity(const std::string& filepath, const FileMetadata& baseline) const {
    std::string backupPath = getVaultBackupPath(filepath);
    int backupFd = openVaultFile(backupPath, O_RDONLY | O_NONBLOCK);
    if (backupFd < 0) {
        Logger::critical("VAULT TAMPER DETECTED: Cannot open backup snapshot for " + filepath);
        return false;
    }
    struct stat st {};
    if (fstat(backupFd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(backupFd);
        Logger::critical("VAULT TAMPER DETECTED: Backup snapshot is not a regular file for " + filepath);
        return false;
    }
    std::string backupHash = calculateSHA256FromFd(backupFd);
    close(backupFd);
    if (backupHash.empty() || backupHash != baseline.sha256) {
        Logger::critical("VAULT TAMPER DETECTED: Backup snapshot hash mismatch for " + filepath);
        return false;
    }
    return true;
}

bool Vault::verifyIntegrity(const std::string& filepath,
                            bool& outHashMismatch,
                            bool& outPermMismatch,
                            bool& outOwnerMismatch,
                            bool& outHardlinkMismatch) const {
    outHashMismatch = false;
    outPermMismatch = false;
    outOwnerMismatch = false;
    outHardlinkMismatch = false;

    std::string normPath = normalizeNoFollow(filepath);
    auto it = baselineDatabase_.find(normPath);
    if (it == baselineDatabase_.end()) {
        return false;
    }

    FileMetadata currentMeta;
    if (!captureMetadataCached(normPath, currentMeta)) {
        // Missing, replaced by symlink, FIFO or other non-regular file
        outHashMismatch = true;
        return true;
    }

    if (currentMeta.sha256 != it->second.sha256) {
        outHashMismatch = true;
    }
    if (currentMeta.permissions != it->second.permissions) {
        outPermMismatch = true;
    }
    if (currentMeta.uid != it->second.uid || currentMeta.gid != it->second.gid) {
        outOwnerMismatch = true;
    }
    // nlink above baseline means another hardlink exists somewhere (could be
    // outside the watched tree), so someone else can still write to this inode.
    if (currentMeta.nlink > it->second.nlink) {
        outHardlinkMismatch = true;
    }

    return true;
}

bool Vault::getBaseline(const std::string& filepath, FileMetadata& outMeta) const {
    std::string normPath = normalizeNoFollow(filepath);
    auto it = baselineDatabase_.find(normPath);
    if (it != baselineDatabase_.end()) {
        outMeta = it->second;
        return true;
    }
    return false;
}

std::vector<FileMetadata> Vault::getBaselinesUnderDir(const std::string& dirPath) const {
    std::vector<FileMetadata> result;
    std::string normDir = normalizeDir(dirPath);
    for (const auto& [path, meta] : baselineDatabase_) {
        if (isPathUnder(path, normDir)) {
            result.push_back(meta);
        }
    }
    return result;
}

bool Vault::hasBaselinesUnderDir(const std::string& dirPath) const {
    std::string normDir = normalizeNoFollow(dirPath);
    for (const auto& [path, meta] : baselineDatabase_) {
        (void)meta;
        if (isPathUnder(path, normDir)) {
            return true;
        }
    }
    return false;
}

std::vector<FileMetadata> Vault::getAllBaselines() const {
    std::vector<FileMetadata> result;
    result.reserve(baselineDatabase_.size());
    for (const auto& [path, meta] : baselineDatabase_) {
        result.push_back(meta);
    }
    return result;
}

bool Vault::registerMonitoredRoot(const std::string& targetDir) {
    std::string normTarget = normalizeDir(targetDir);
    if (normTarget.empty() || conflictsWithVault(normTarget)) {
        Logger::critical("Invalid or vault-overlapping monitored directory: " + targetDir);
        return false;
    }
    if (std::find(monitoredRoots_.begin(), monitoredRoots_.end(), normTarget) == monitoredRoots_.end()) {
        monitoredRoots_.push_back(normTarget);
    }
    return true;
}

size_t Vault::getBaselineCount() const {
    return baselineDatabase_.size();
}

const std::string& Vault::getVaultAbsDir() const {
    return vaultAbsDir_;
}

bool Vault::hasHmacKeyLoaded() const {
    return !hmacKey_.empty();
}
