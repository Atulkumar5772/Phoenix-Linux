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

enum class BaselineLoadStatus {
    NOT_FOUND,
    OK,
    CORRUPTED
};

class Vault {
public:
    explicit Vault(const std::string& vaultStorageDir = ".vault");
    ~Vault();

    Vault(const Vault&) = delete;
    Vault& operator=(const Vault&) = delete;

    // Acquire exclusive non-blocking lock on vault/.phoenix.lock (prevents dual-daemon corruption)
    bool acquireLock();

    // Compute SHA-256 hash using OpenSSL EVP from an already-open fd (no TOCTOU)
    static std::string calculateSHA256FromFd(int fd);

    // Compute SHA-256 hash safely using O_NOFOLLOW | O_NONBLOCK
    static std::string calculateSHA256(const std::string& filepath);

    // Capture file stats + hash atomically via open(O_RDONLY | O_NOFOLLOW | O_NONBLOCK) + fstat()
    static bool captureMetadata(const std::string& filepath, FileMetadata& outMeta);

    // Initialize or reconcile baseline snapshot for a directory.
    // When allowNewFiles is false (normal restart with existing DB), new files are NOT auto-trusted.
    bool initializeBaseline(const std::string& targetDir, bool allowNewFiles = true);

    // Persist and load baseline database on disk (mode 0600 + checksum)
    bool saveBaselineDb() const;
    BaselineLoadStatus loadBaselineDb();
    void clearBaseline();

    // Create a secure atomic backup copy inside vault (0700 dirs, 0600 files)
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
    bool hasBaselinesUnderDir(const std::string& dirPath) const;

    // Get all baseline entries (for reconciliation / overflow recovery)
    std::vector<FileMetadata> getAllBaselines() const;

    // Get backup copy path in vault
    std::string getVaultBackupPath(const std::string& originalPath) const;

    // Containment checks (bidirectional vault vs monitored dir safety)
    bool isInsideVault(const std::string& path) const;
    bool conflictsWithVault(const std::string& monitoredDir) const;

    // Canonicalizes directory path (follows symlinks on directory)
    static std::string normalizeDir(const std::string& path);

    // Canonicalizes ONLY parent directory; preserves final filename without resolving symlinks
    static std::string normalizeNoFollow(const std::string& path);

    static bool isPathUnder(const std::string& child, const std::string& parent);

private:
    std::string vaultDir_;
    std::string vaultAbsDir_;
    int lockFd_ = -1;
    std::unordered_map<std::string, FileMetadata> baselineDatabase_;
};

#endif // VAULT_HPP
