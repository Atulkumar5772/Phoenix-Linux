#include "vault.hpp"
#include "logger.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

namespace fs = std::filesystem;

namespace {
bool isValidHexSha256(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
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

Vault::Vault(const std::string& vaultStorageDir) : vaultDir_(vaultStorageDir) {
    std::error_code ec;
    if (!fs::exists(vaultDir_, ec)) {
        fs::create_directories(vaultDir_, ec);
    }
    chmod(vaultDir_.c_str(), 0700);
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
    // O_NONBLOCK prevents hanging on FIFOs/device nodes; fstat verifies regular file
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
    outMeta.sha256 = calculateSHA256FromFd(fd);
    close(fd);

    return !outMeta.sha256.empty();
}

std::string Vault::getVaultBackupPath(const std::string& originalPath) const {
    std::string cleanPath = normalizeNoFollow(originalPath);
    if (!cleanPath.empty() && cleanPath.front() == '/') {
        cleanPath = cleanPath.substr(1);
    }
    return (fs::path(vaultAbsDir_) / "snapshots" / cleanPath).string();
}

bool Vault::createSnapshot(const std::string& sourceFile) {
    int srcFd = open(sourceFile.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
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
    // Harden all directories under vaultAbsDir_ (including pre-existing ones) to 0700
    for (fs::path p = targetDir; !p.empty(); p = p.parent_path()) {
        chmod(p.c_str(), 0700);
        if (p == fs::path(vaultAbsDir_)) break;
    }

    std::string tmpBackup = backupTarget + ".tmp";
    int dstFd = open(tmpBackup.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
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

bool Vault::saveBaselineDb() const {
    std::string dbPath = (fs::path(vaultAbsDir_) / ".baseline.db").string();
    std::string tmpPath = dbPath + ".tmp";
    std::string sigPath = (fs::path(vaultAbsDir_) / ".baseline.sha256").string();
    std::string tmpSigPath = sigPath + ".tmp";

    int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    fchmod(fd, 0600);

    std::ostringstream oss;
    for (const auto& [path, meta] : baselineDatabase_) {
        oss << path << "\t" << meta.sha256 << "\t"
            << std::oct << meta.permissions << std::dec << "\t"
            << meta.uid << "\t" << meta.gid << "\n";
    }
    std::string data = oss.str();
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

    std::string dbHash = calculateSHA256(dbPath);
    if (dbHash.empty()) return false;

    int sigFd = open(tmpSigPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (sigFd < 0) return false;
    fchmod(sigFd, 0600);
    std::string sigLine = dbHash + "\n";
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

    if (!fs::exists(dbPath) && !fs::exists(sigPath)) {
        return BaselineLoadStatus::NOT_FOUND;
    }
    if (!fs::exists(dbPath) || !fs::exists(sigPath)) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Missing .baseline.db or .baseline.sha256!");
        return BaselineLoadStatus::CORRUPTED;
    }

    std::ifstream sigIn(sigPath);
    std::string expectedHash;
    if (!sigIn.is_open() || !std::getline(sigIn, expectedHash) || !isValidHexSha256(expectedHash)) {
        Logger::critical("BASELINE DB TAMPER DETECTED: Signature file unreadable or malformed!");
        return BaselineLoadStatus::CORRUPTED;
    }

    std::string actualHash = calculateSHA256(dbPath);
    if (actualHash.empty() || actualHash != expectedHash) {
        Logger::critical("BASELINE DB TAMPER DETECTED: .baseline.db checksum mismatch!");
        return BaselineLoadStatus::CORRUPTED;
    }

    std::ifstream dbIn(dbPath);
    if (!dbIn.is_open()) {
        return BaselineLoadStatus::CORRUPTED;
    }

    std::unordered_map<std::string, FileMetadata> loaded;
    std::string line;
    while (std::getline(dbIn, line)) {
        if (line.empty()) continue;
        std::istringstream iss(line);
        FileMetadata meta;
        std::string permOct;
        if (!std::getline(iss, meta.path, '\t') ||
            !std::getline(iss, meta.sha256, '\t') ||
            !std::getline(iss, permOct, '\t') ||
            !(iss >> meta.uid) ||
            !(iss.ignore(1) && (iss >> meta.gid))) {
            Logger::critical("BASELINE DB CORRUPTED: Malformed record line.");
            return BaselineLoadStatus::CORRUPTED;
        }
        if (meta.path.empty() || meta.path.front() != '/' || !isValidHexSha256(meta.sha256)) {
            Logger::critical("BASELINE DB CORRUPTED: Invalid path or hash format.");
            return BaselineLoadStatus::CORRUPTED;
        }
        try {
            meta.permissions = static_cast<mode_t>(std::stoul(permOct, nullptr, 8));
        } catch (...) {
            Logger::critical("BASELINE DB CORRUPTED: Invalid octal permission field.");
            return BaselineLoadStatus::CORRUPTED;
        }
        loaded[meta.path] = meta;
    }

    baselineDatabase_ = std::move(loaded);
    Logger::info("Loaded persisted baseline DB (" + std::to_string(baselineDatabase_.size()) + " entries verified).");
    return BaselineLoadStatus::OK;
}

void Vault::clearBaseline() {
    baselineDatabase_.clear();
}

bool Vault::initializeBaseline(const std::string& targetDir, bool allowNewFiles) {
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

            if (entry.is_regular_file()) {
                if (baselineDatabase_.find(entryPath) != baselineDatabase_.end()) {
                    continue; // Already trusted in baseline
                }
                if (!allowNewFiles) {
                    Logger::warn("UNTRACKED FILE DETECTED (offline drop, NOT added to baseline): " + entryPath);
                    continue;
                }
                FileMetadata meta;
                if (captureMetadata(entryPath, meta)) {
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
    std::string backupHash = calculateSHA256(backupPath);
    if (backupHash.empty() || backupHash != baseline.sha256) {
        Logger::critical("VAULT TAMPER DETECTED: Backup snapshot hash mismatch for " + filepath);
        return false;
    }
    return true;
}

bool Vault::verifyIntegrity(const std::string& filepath,
                            bool& outHashMismatch,
                            bool& outPermMismatch,
                            bool& outOwnerMismatch) const {
    outHashMismatch = false;
    outPermMismatch = false;
    outOwnerMismatch = false;

    std::string normPath = normalizeNoFollow(filepath);
    auto it = baselineDatabase_.find(normPath);
    if (it == baselineDatabase_.end()) {
        return false;
    }

    FileMetadata currentMeta;
    if (!captureMetadata(normPath, currentMeta)) {
        // File missing, replaced with symlink, or replaced with FIFO/special file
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
