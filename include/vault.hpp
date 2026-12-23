#ifndef VAULT_HPP
#define VAULT_HPP

#include <string>
#include <unordered_map>
#include <vector>
#include <sys/stat.h>

// Structure to hold a file's security baseline
struct FileMetadata {
    std::string path;
    std::string sha256;
    mode_t permissions; // e.g., 0644, 0755 (includes SUID/SGID 07777)
    uid_t uid;          // User Owner ID
    gid_t gid;          // Group Owner ID
};

class Vault {
public:
    explicit Vault(const std::string& vaultStorageDir = ".vault");

    // Compute SHA-256 hash using OpenSSL EVP from an already-open fd (no TOCTOU)
    static std::string calculateSHA256FromFd(int fd);

    // Compute SHA-256 hash safely using O_NOFOLLOW
    static std::string calculateSHA256(const std::string& filepath);

    // Capture file stats + hash atomically via open(O_NOFOLLOW) + fstat()
    static bool captureMetadata(const std::string& filepath, FileMetadata& outMeta);

    // Initialize or reconcile baseline snapshot for a directory
    bool initializeBaseline(const std::string& targetDir);

    // Persist and load baseline database on disk (mode 0600 + checksum)
    bool saveBaselineDb() const;
    bool loadBaselineDb();

    // Create a secure backup copy inside vault (0700 dirs, 0600 files)
    bool createSnapshot(const std::string& sourceFile);

    // Verify backup snapshot in vault against baseline SHA-256 before restore
    bool verifyBackupIntegrity(const std::string& filepath, const FileMetadata& baseline) const;

    // Check if live file matches baseline hash, permissions, and ownership
    bool verifyIntegrity(const std::string& filepath,
                         bool& outHashMismatch,
                         bool& outPermMismatch,
                         bool& outOwnerMismatch) const;

    // Get baseline metadata for rollback
    bool getBaseline(const std::string& filepath, FileMetadata& outMeta) const;

    // Get all baseline entries under a directory prefix (for subdir delete/move recovery)
    std::vector<FileMetadata> getBaselinesUnderDir(const std::string& dirPath) const;

    // Get all baseline entries (for reconciliation / overflow recovery)
    std::vector<FileMetadata> getAllBaselines() const;

    // Get backup copy path in vault
    std::string getVaultBackupPath(const std::string& originalPath) const;

    // Check if path resides inside the vault directory itself
    bool isInsideVault(const std::string& path) const;

    static std::string normalizePath(const std::string& path);

private:
    std::string vaultDir_;
    std::string vaultAbsDir_;
    std::unordered_map<std::string, FileMetadata> baselineDatabase_;
};

#endif // VAULT_HPP
