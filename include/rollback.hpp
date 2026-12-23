#ifndef ROLLBACK_HPP
#define ROLLBACK_HPP

#include "vault.hpp"
#include "watcher.hpp"
#include <string>
#include <vector>
#include <unordered_set>
#include <mutex>
#include <atomic>
#include <cstdint>

struct SecurityStats {
    uint64_t totalEvents = 0;
    uint64_t contentRollbacks = 0;
    uint64_t permissionRollbacks = 0;
    uint64_t ownershipRollbacks = 0;
    uint64_t deletionRollbacks = 0;
    uint64_t untrackedAlerts = 0;
    uint64_t failedRollbacks = 0;
};

class RollbackEngine {
public:
    RollbackEngine(Vault& vault,
                   Watcher* watcher = nullptr,
                   bool autoRollback = true,
                   const std::string& auditLogPath = "phoenix-audit.log");

    // Main event handler (detects, logs in real time, and optionally heals)
    bool autoHeal(const std::string& filepath, uint32_t inotifyMask);

    // Reconcile baseline files under monitoredRoots against live filesystem
    void reconcileAll(const std::vector<std::string>& monitoredRoots);

    // Audit & Attack Statistics
    SecurityStats getStats() const;
    void printAuditSummary() const;
    void saveAuditReport(const std::string& reportPath = "") const;

private:
    Vault& vault_;
    Watcher* watcher_;
    bool autoRollback_;
    std::string auditLogPath_;

    // Attack & Rollback Counters
    std::atomic<uint64_t> totalEvents_{0};
    std::atomic<uint64_t> contentRollbacks_{0};
    std::atomic<uint64_t> permissionRollbacks_{0};
    std::atomic<uint64_t> ownershipRollbacks_{0};
    std::atomic<uint64_t> deletionRollbacks_{0};
    std::atomic<uint64_t> untrackedAlerts_{0};
    std::atomic<uint64_t> failedRollbacks_{0};

    std::unordered_set<std::string> activeTempPaths_;
    std::mutex tempMutex_;

    bool isInternalTempPath(const std::string& path);
    void registerTempPath(const std::string& path);
    void unregisterTempPath(const std::string& path);

    bool restoreContentAndMetadata(const std::string& filepath, const FileMetadata& baseline);
    bool restoreMetadataFd(const std::string& filepath, const FileMetadata& baseline, bool fixOwner, bool fixPerm);
    bool restoreDirectoryTree(const std::string& dirPath);
    void scanDirectoryForUntracked(const std::string& dirPath);
    void appendAuditEvent(const std::string& eventType, const std::string& target, const std::string& outcome) const;
};

#endif // ROLLBACK_HPP
