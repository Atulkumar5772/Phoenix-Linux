#include "vault.hpp"
#include "logger.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

namespace fs = std::filesystem;

std::string Vault::normalizePath(const std::string& path) {
    if (path.empty()) return "";
    std::error_code ec;
    fs::path abs = fs::absolute(fs::path(path), ec);
    if (ec) {
        return fs::path(path).lexically_normal().string();
    }
    fs::path canon = fs::weakly_canonical(abs, ec);
    if (ec) {
        return abs.lexically_normal().string();
    }
    return canon.lexically_normal().string();
}

Vault::Vault(const std::string& vaultStorageDir) : vaultDir_(vaultStorageDir) {
    std::error_code ec;
    if (!fs::exists(vaultDir_, ec)) {
        fs::create_directories(vaultDir_, ec);
    }
    chmod(vaultDir_.c_str(), 0700);
    vaultAbsDir_ = normalizePath(vaultDir_);
}

bool Vault::isInsideVault(const std::string& path) const {
    std::string norm = normalizePath(path);
    if (norm == vaultAbsDir_) return true;
    std::string prefix = vaultAbsDir_;
    if (!prefix.empty() && prefix.back() != '/') prefix += '/';
    return norm.rfind(prefix, 0) == 0;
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
    int fd = open(filepath.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return "";
    std::string digest = calculateSHA256FromFd(fd);
    close(fd);
    return digest;
}

bool Vault::captureMetadata(const std::string& filepath, FileMetadata& outMeta) {
    int fd = open(filepath.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return false; // Rejects missing files and symlinks atomically
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }

    outMeta.path = normalizePath(filepath);
    outMeta.permissions = st.st_mode & 07777;
    outMeta.uid = st.st_uid;
    outMeta.gid = st.st_gid;
    outMeta.sha256 = calculateSHA256FromFd(fd);
    close(fd);

    return !outMeta.sha256.empty();
}

std::string Vault::getVaultBackupPath(const std::string& originalPath) const {
    std::string cleanPath = normalizePath(originalPath);
    if (!cleanPath.empty() && cleanPath.front() == '/') {
        cleanPath = cleanPath.substr(1);
    }
    return (fs::path(vaultAbsDir_) / "snapshots" / cleanPath).string();
}

bool Vault::createSnapshot(const std::string& sourceFile) {
    int srcFd = open(sourceFile.c_str(), O_RDONLY | O_NOFOLLOW);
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
        // Harden every directory created under vaultAbsDir_ to 0700
        for (fs::path p = targetDir; p != fs::path(vaultAbsDir_).parent_path() && !p.empty(); p = p.parent_path()) {
            chmod(p.c_str(), 0700);
            if (p == fs::path(vaultAbsDir_)) break;
        }
    }

    int dstFd = open(backupTarget.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (dstFd < 0) {
        close(srcFd);
        Logger::critical("Failed to open vault snapshot " + backupTarget);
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

    fsync(dstFd);
    close(dstFd);
    close(srcFd);
    return ok;
}

bool Vault::saveBaselineDb() const {
    std::string dbPath = (fs::path(vaultAbsDir_) / ".baseline.db").string();
    std::string tmpPath = dbPath + ".tmp";
    std::string sigPath = (fs::path(vaultAbsDir_) / ".baseline.sha256").string();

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

    std::string dbHash = calculateSHA256(dbPath);
    if (dbHash.empty()) return false;

    int sigFd = open(sigPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (sigFd < 0) return false;
    fchmod(sigFd, 0600);
    std::string sigLine = dbHash + "\n";
    ssize_t sw = write(sigFd, sigLine.data(), sigLine.size());
    fsync(sigFd);
    close(sigFd);
    return sw == static_cast<ssize_t>(sigLine.size());
}

bool Vault::loadBaselineDb() {
    std::string dbPath = (fs::path(vaultAbsDir_) / ".baseline.db").string();
    std::string sigPath = (fs::path(vaultAbsDir_) / ".baseline.sha256").string();

    if (!fs::exists(dbPath)) {
        return false; // First run
    }

    std::ifstream sigIn(sigPath);
    std::string expectedHash;
    if (!sigIn.is_open() || !std::getline(sigIn, expectedHash)) {
        Logger::critical("Baseline signature missing or unreadable! Refusing untrusted baseline.");
        return false;
    }

    std::string actualHash = calculateSHA256(dbPath);
    if (actualHash.empty() || actualHash != expectedHash) {
        Logger::critical("BASELINE DB TAMPER DETECTED: .baseline.db checksum mismatch!");
        return false;
    }

    std::ifstream dbIn(dbPath);
    if (!dbIn.is_open()) return false;

    std::unordered_map<std::string, FileMetadata> loaded;
    std::string line;
    while (std::getline(dbIn, line)) {
        if (line.empty()) continue;
        std::istringstream iss(line);
        FileMetadata meta;
        std::string permOct;
        if (std::getline(iss, meta.path, '\t') &&
            std::getline(iss, meta.sha256, '\t') &&
            std::getline(iss, permOct, '\t') &&
            (iss >> meta.uid) &&
            (iss.ignore(1) && (iss >> meta.gid))) {
            meta.permissions = static_cast<mode_t>(std::stoul(permOct, nullptr, 8));
            loaded[meta.path] = meta;
        }
    }

    baselineDatabase_ = std::move(loaded);
    Logger::info("Loaded persisted baseline DB (" + std::to_string(baselineDatabase_.size()) + " entries verified).");
    return true;
}

bool Vault::initializeBaseline(const std::string& targetDir) {
    std::string normTarget = normalizePath(targetDir);
    if (!fs::exists(normTarget) || !fs::is_directory(normTarget)) {
        Logger::critical("Target directory does not exist: " + targetDir);
        return false;
    }
    if (isInsideVault(normTarget)) {
        Logger::critical("Vault directory cannot be inside monitored directory: " + normTarget);
        return false;
    }

    Logger::info("Creating/Reconciling Security Baseline & Snapshots for: " + normTarget);
    size_t added = 0;

    try {
        for (const auto& entry : fs::recursive_directory_iterator(
                 normTarget, fs::directory_options::skip_permission_denied)) {
            std::string entryPath = normalizePath(entry.path().string());
            if (isInsideVault(entryPath)) continue;

            if (entry.is_regular_file() && !entry.is_symlink()) {
                if (baselineDatabase_.find(entryPath) != baselineDatabase_.end()) {
                    // Already persisted from previous run — keep trusted baseline!
                    continue;
                }
                FileMetadata meta;
                if (captureMetadata(entryPath, meta)) {
                    baselineDatabase_[entryPath] = meta;
                    createSnapshot(entryPath);
                    added++;
                    Logger::info("  [Baseline Recorded] " + entryPath + " | Hash: " + meta.sha256.substr(0, 8) + "...");
                }
            }
        }
    } catch (const std::exception& e) {
        Logger::critical("Baseline scan error: " + std::string(e.what()));
        return false;
    }

    if (added > 0 || !fs::exists((fs::path(vaultAbsDir_) / ".baseline.db"))) {
        saveBaselineDb();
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

    std::string normPath = normalizePath(filepath);
    auto it = baselineDatabase_.find(normPath);
    if (it == baselineDatabase_.end()) {
        return false;
    }

    FileMetadata currentMeta;
    if (!captureMetadata(normPath, currentMeta)) {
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
    std::string normPath = normalizePath(filepath);
    auto it = baselineDatabase_.find(normPath);
    if (it != baselineDatabase_.end()) {
        outMeta = it->second;
        return true;
    }
    return false;
}

std::vector<FileMetadata> Vault::getBaselinesUnderDir(const std::string& dirPath) const {
    std::vector<FileMetadata> result;
    std::string normDir = normalizePath(dirPath);
    std::string prefix = normDir;
    if (!prefix.empty() && prefix.back() != '/') prefix += '/';

    for (const auto& [path, meta] : baselineDatabase_) {
        if (path == normDir || path.rfind(prefix, 0) == 0) {
            result.push_back(meta);
        }
    }
    return result;
}

std::vector<FileMetadata> Vault::getAllBaselines() const {
    std::vector<FileMetadata> result;
    result.reserve(baselineDatabase_.size());
    for (const auto& [path, meta] : baselineDatabase_) {
        result.push_back(meta);
    }
    return result;
}
