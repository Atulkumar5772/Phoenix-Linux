#ifndef ROLLBACK_HPP
#define ROLLBACK_HPP

#include "vault.hpp"
#include "watcher.hpp"
#include <string>
#include <vector>
#include <unordered_set>
#include <unordered_map>
#include <chrono>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <thread>
#include <atomic>
#include <array>
#include <cstdint>

struct SecurityStats {
    uint64_t totalEvents = 0;
    uint64_t contentRollbacks = 0;
    uint64_t permissionRollbacks = 0;
    uint64_t ownershipRollbacks = 0;
    uint64_t deletionRollbacks = 0;
    uint64_t hardlinkRollbacks = 0;
    uint64_t untrackedAlerts = 0;
    uint64_t failedRollbacks = 0;
};

class RollbackEngine {
public:
    RollbackEngine(Vault& vault,
                   Watcher* watcher = nullptr,
                   bool autoRollback = true,
                   const std::string& auditLogPath = "phoenix-audit.log");
    ~RollbackEngine();

    RollbackEngine(const RollbackEngine&) = delete;
    RollbackEngine& operator=(const RollbackEngine&) = delete;

    // Worker lanes: events for the same path always land in the same lane so
    // they stay ordered, while different paths can heal in parallel.
    void startWorkers(size_t workerCount = 0);
    void enqueueEvent(const std::string& filepath, uint32_t inotifyMask);
    void shutdown();

    // Drain all queued worker tasks, then run a full baseline reconciliation.
    void reconcileSynchronized(const std::vector<std::string>& monitoredRoots);

    // Main synchronous event handler (still usable directly in tests/tools)
    bool autoHeal(const std::string& filepath, uint32_t inotifyMask);

    // Reconcile baseline files under monitoredRoots against live filesystem
    void reconcileAll(const std::vector<std::string>& monitoredRoots);

    // Audit & Attack Statistics
    SecurityStats getStats() const;
    void printAuditSummary() const;
    void saveAuditReport(const std::string& reportPath = "") const;
    void saveAuditJson(const std::string& reportPath = "phoenix-audit.json") const;

private:
    struct Lane {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::function<void()>> queue;
        std::thread thread;
        bool stop = false;
    };

    Vault& vault_;
    Watcher* watcher_;
    bool autoRollback_;
    std::string auditLogPath_;

    std::vector<std::unique_ptr<Lane>> lanes_;
    // Per-path striped locks: directory restores and file events on the same
    // path cannot run together, but unrelated paths still heal in parallel.
    std::array<std::mutex, 64> pathStripes_;
    std::mutex dirRestoreMutex_;

    // Attack & Rollback Counters
    std::atomic<uint64_t> totalEvents_{0};
    std::atomic<uint64_t> contentRollbacks_{0};
    std::atomic<uint64_t> permissionRollbacks_{0};
    std::atomic<uint64_t> ownershipRollbacks_{0};
    std::atomic<uint64_t> deletionRollbacks_{0};
    std::atomic<uint64_t> hardlinkRollbacks_{0};
    std::atomic<uint64_t> untrackedAlerts_{0};
    std::atomic<uint64_t> failedRollbacks_{0};

    struct TempPathRecord {
        uint64_t dev = 0;
        uint64_t ino = 0;
        bool active = true;
        std::chrono::steady_clock::time_point expiresAt{};
    };
    std::unordered_map<std::string, TempPathRecord> tempPaths_;
    std::mutex tempMutex_;

    bool isInternalTempPath(const std::string& path);
    void registerTempPath(const std::string& path);
    void recordTempIdentity(const std::string& path, uint64_t dev, uint64_t ino);
    void unregisterTempPath(const std::string& path);

    void laneLoop(size_t laneIndex);
    void waitForLanesIdle();
    std::mutex& stripeFor(const std::string& path);

    bool restoreContentAndMetadata(const std::string& filepath, const FileMetadata& baseline);
    bool restoreMetadataFd(const std::string& filepath, const FileMetadata& baseline, bool fixOwner, bool fixPerm);
    bool restoreDirectoryTree(const std::string& dirPath);
    void scanDirectoryForUntracked(const std::string& dirPath);
    void appendAuditEvent(const std::string& eventType, const std::string& target, const std::string& outcome) const;
};

#endif // ROLLBACK_HPP
