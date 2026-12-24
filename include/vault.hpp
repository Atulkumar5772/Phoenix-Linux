#ifndef VAULT_HPP
#define VAULT_HPP

#include <string>
#include <unordered_map>
#include <vector>
#include <sys/stat.h>
#include <atomic>
#include <mutex>
#include <cstdint>

// Structure to hold a file's security baseline
struct FileMetadata {
    std::string path;
    std::string sha256;
    mode_t permissions; // e.g., 0644, 0755 (includes SUID/SGID 07777)
    uid_t uid;          // User Owner ID
    gid_t gid;          // Group Owner ID
    uint64_t inode = 0; // inode number at baseline time
    uint64_t dev = 0;   // device id at baseline time
    uint64_t nlink = 1; // hardlink count at baseline time (detect link tampering)
};

enum class BaselineLoadStatus {
    NOT_FOUND,
    OK,
    CORRUPTED
};

class Vault {
public:
    // createIfMissing=false keeps --status/--verify from creating the vault dir.
    explicit Vault(const std::string& vaultStorageDir = ".vault", bool createIfMissing = true);
    ~Vault();

    Vault(const Vault&) = delete;
    Vault& operator=(const Vault&) = delete;

    // Non-blocking exclusive lock on vault/.phoenix.lock (one daemon per vault)
    bool acquireLock();

    // SHA-256 from an already-open fd (no second path lookup)
    static std::string calculateSHA256FromFd(int fd);

    // Open with O_NOFOLLOW | O_NONBLOCK and hash
    static std::string calculateSHA256(const std::string& filepath);

    // Open, fstat and hash from the same fd
    static bool captureMetadata(const std::string& filepath, FileMetadata& outMeta);

    // Cached wrapper used from the event loop and reconcile passes. The cache key
    // includes dev/inode/size/mtime/ctime, so even a same-size rewrite with a
    // forged mtime misses the cache and gets re-hashed.
    bool captureMetadataCached(const std::string& filepath, FileMetadata& outMeta) const;

    // Open below a trusted root with openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS).
    // Falls back to component-wise openat()+O_NOFOLLOW if openat2 is unavailable.
    static int openBeneath(const std::string& rootDir, const std::string& targetPath, int flags, mode_t mode = 0);
    static bool openat2Available();

    // Open helpers for monitored files and vault files
    int openMonitoredFile(const std::string& filepath, int flags, mode_t mode = 0) const;
    int openVaultFile(const std::string& filepath, int flags, mode_t mode = 0) const;

    // Create missing directories one component at a time under a monitored root,
    // never through a symlink. Rejects paths outside the roots.
    bool ensureMonitoredDirectory(const std::string& dirPath) const;

    void getHashCacheStats(uint64_t& hits, uint64_t& misses) const;

    // Scan a directory into the baseline. With allowNewFiles=false (restart with an
    // existing DB), new files are only warned about and not added.
    bool initializeBaseline(const std::string& targetDir, bool allowNewFiles = true);

    // Save/load .baseline.db with its HMAC-SHA256 signature (0600)
    bool saveBaselineDb() const;
    BaselineLoadStatus loadBaselineDb();
    void clearBaseline();

    // Copy a file into vault/snapshots (0700 dirs, 0600 files)
    bool createSnapshot(const std::string& sourceFile);

    // Check snapshot hash against baseline before restoring
    bool verifyBackupIntegrity(const std::string& filepath, const FileMetadata& baseline) const;

    // Compare live file against baseline (hash, mode, owner, nlink)
    bool verifyIntegrity(const std::string& filepath,
                         bool& outHashMismatch,
                         bool& outPermMismatch,
                         bool& outOwnerMismatch,
                         bool& outHardlinkMismatch) const;

    // Get baseline metadata for rollback
    bool getBaseline(const std::string& filepath, FileMetadata& outMeta) const;

    // Get all baseline entries under a directory prefix (for subdir delete/move recovery)
    std::vector<FileMetadata> getBaselinesUnderDir(const std::string& dirPath) const;
    bool hasBaselinesUnderDir(const std::string& dirPath) const;

    // Get all baseline entries (for reconciliation / overflow recovery)
    std::vector<FileMetadata> getAllBaselines() const;

    // Add a monitored root without scanning or touching disk (read-only CLI)
    bool registerMonitoredRoot(const std::string& targetDir);

    // Small accessors used by --status / --verify
    size_t getBaselineCount() const;
    const std::string& getVaultAbsDir() const;
    bool hasHmacKeyLoaded() const;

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
    struct CachedHash {
        uint64_t dev = 0;
        uint64_t ino = 0;
        uint64_t size = 0;
        int64_t mtimeSec = 0;
        int64_t mtimeNsec = 0;
        int64_t ctimeSec = 0;
        int64_t ctimeNsec = 0;
        std::string sha256;
    };

    std::string vaultDir_;
    std::string vaultAbsDir_;
    int lockFd_ = -1;
    std::unordered_map<std::string, FileMetadata> baselineDatabase_;
    std::vector<std::string> monitoredRoots_;
    mutable std::vector<unsigned char> hmacKey_;

    mutable std::mutex hashCacheMutex_;
    mutable std::unordered_map<std::string, CachedHash> hashCache_;
    mutable std::atomic<uint64_t> hashCacheHits_{0};
    mutable std::atomic<uint64_t> hashCacheMisses_{0};

    bool ensureHmacKey() const;
    bool loadHmacKey() const;
    std::string computeHmac(const std::string& data) const;
};

#endif // VAULT_HPP
