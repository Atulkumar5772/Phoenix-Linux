#include "rollback.hpp"
#include "logger.hpp"
#include <filesystem>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/rand.h>
#include <cstdio>
#include <ctime>
#include <chrono>
#include <sstream>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <exception>

namespace fs = std::filesystem;

namespace {
std::string generateSecureHexSuffix() {
    unsigned char buf[8];
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        // time+pid fallback if RAND_bytes fails
        std::ostringstream fb;
        fb << std::hex << static_cast<unsigned long>(getpid()) << "_"
           << static_cast<unsigned long>(std::chrono::steady_clock::now().time_since_epoch().count());
        return fb.str();
    }
    std::ostringstream oss;
    for (unsigned char b : buf) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

std::string utcTimestampIso() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    struct tm tmBuf {};
    gmtime_r(&t, &tmBuf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmBuf);
    return std::string(buf);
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

RollbackEngine::RollbackEngine(Vault& vault,
                               Watcher* watcher,
                               bool autoRollback,
                               const std::string& auditLogPath)
    : vault_(vault),
      watcher_(watcher),
      autoRollback_(autoRollback),
      auditLogPath_(auditLogPath) {}

RollbackEngine::~RollbackEngine() {
    shutdown();
}

void RollbackEngine::startWorkers(size_t workerCount) {
    if (!lanes_.empty()) return;
    if (workerCount == 0) {
        unsigned hc = std::thread::hardware_concurrency();
        workerCount = (hc == 0) ? 2 : std::min<size_t>(4, std::max<size_t>(2, hc));
    }
    if (workerCount == 0) workerCount = 1;

    lanes_.reserve(workerCount);
    for (size_t i = 0; i < workerCount; ++i) {
        lanes_.push_back(std::make_unique<Lane>());
    }
    for (size_t i = 0; i < workerCount; ++i) {
        lanes_[i]->thread = std::thread([this, i]() { laneLoop(i); });
    }
    Logger::info("Started " + std::to_string(workerCount) + " background rollback worker lanes.");
}

std::mutex& RollbackEngine::stripeFor(const std::string& path) {
    return pathStripes_[std::hash<std::string>{}(path) % pathStripes_.size()];
}

void RollbackEngine::laneLoop(size_t laneIndex) {
    Lane& lane = *lanes_[laneIndex];
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lock(lane.mutex);
            lane.cv.wait(lock, [&lane]() { return lane.stop || !lane.queue.empty(); });
            if (lane.queue.empty() && lane.stop) break;
            task = std::move(lane.queue.front());
            lane.queue.pop_front();
        }
        try {
            task();
        } catch (const std::exception& e) {
            Logger::critical("Worker task exception: " + std::string(e.what()));
        } catch (...) {
            Logger::critical("Worker task unknown exception.");
        }
    }
}

void RollbackEngine::enqueueEvent(const std::string& filepath, uint32_t inotifyMask) {
    if (lanes_.empty()) {
        autoHeal(filepath, inotifyMask);
        return;
    }
    size_t idx = std::hash<std::string>{}(filepath) % lanes_.size();
    Lane& lane = *lanes_[idx];
    {
        std::lock_guard<std::mutex> lock(lane.mutex);
        if (lane.stop) return;
        lane.queue.push_back([this, filepath, inotifyMask]() {
            autoHeal(filepath, inotifyMask);
        });
    }
    lane.cv.notify_one();
}

void RollbackEngine::waitForLanesIdle() {
    if (lanes_.empty()) return;

    struct Barrier {
        std::mutex mutex;
        std::condition_variable cv;
        size_t remaining = 0;
    };
    auto barrier = std::make_shared<Barrier>();
    barrier->remaining = lanes_.size();

    for (auto& lanePtr : lanes_) {
        Lane& lane = *lanePtr;
        {
            std::lock_guard<std::mutex> lock(lane.mutex);
            lane.queue.push_back([barrier]() {
                std::lock_guard<std::mutex> bl(barrier->mutex);
                if (--barrier->remaining == 0) {
                    barrier->cv.notify_all();
                }
            });
        }
        lane.cv.notify_one();
    }

    std::unique_lock<std::mutex> lock(barrier->mutex);
    barrier->cv.wait(lock, [&barrier]() { return barrier->remaining == 0; });
}

void RollbackEngine::reconcileSynchronized(const std::vector<std::string>& monitoredRoots) {
    waitForLanesIdle();
    reconcileAll(monitoredRoots);
}

void RollbackEngine::shutdown() {
    if (lanes_.empty()) return;
    for (auto& lanePtr : lanes_) {
        {
            std::lock_guard<std::mutex> lock(lanePtr->mutex);
            lanePtr->stop = true;
        }
        lanePtr->cv.notify_all();
    }
    for (auto& lanePtr : lanes_) {
        if (lanePtr->thread.joinable()) {
            lanePtr->thread.join();
        }
    }
    lanes_.clear();
}

bool RollbackEngine::isInternalTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = tempPaths_.begin(); it != tempPaths_.end(); ) {
        if (!it->second.active && it->second.expiresAt <= now) {
            it = tempPaths_.erase(it);
        } else {
            ++it;
        }
    }

    auto it = tempPaths_.find(path);
    if (it == tempPaths_.end()) return false;
    if (it->second.active) return true;
    if (it->second.dev == 0 && it->second.ino == 0) return false;

    // Events for the staging file can still be queued after the rename. Ignore the
    // path only if it is gone or still points to the temp inode we created.
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return true;
    return static_cast<uint64_t>(st.st_dev) == it->second.dev &&
           static_cast<uint64_t>(st.st_ino) == it->second.ino;
}

void RollbackEngine::registerTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    tempPaths_[path] = TempPathRecord{};
}

void RollbackEngine::recordTempIdentity(const std::string& path, uint64_t dev, uint64_t ino) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    auto it = tempPaths_.find(path);
    if (it != tempPaths_.end()) {
        it->second.dev = dev;
        it->second.ino = ino;
    }
}

void RollbackEngine::unregisterTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    auto it = tempPaths_.find(path);
    if (it != tempPaths_.end()) {
        it->second.active = false;
        it->second.expiresAt = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    }
}

void RollbackEngine::appendAuditEvent(const std::string& eventType,
                                      const std::string& target,
                                      const std::string& outcome) const {
    if (auditLogPath_.empty()) return;
    int fd = open(auditLogPath_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    fchmod(fd, 0600);

    std::ostringstream oss;
    oss << utcTimestampIso() << " | " << eventType << " | " << target << " | " << outcome << "\n";
    std::string line = oss.str();
    ssize_t written = write(fd, line.data(), line.size());
    (void)written;
    close(fd);
}

SecurityStats RollbackEngine::getStats() const {
    SecurityStats s;
    s.totalEvents = totalEvents_.load();
    s.contentRollbacks = contentRollbacks_.load();
    s.permissionRollbacks = permissionRollbacks_.load();
    s.ownershipRollbacks = ownershipRollbacks_.load();
    s.deletionRollbacks = deletionRollbacks_.load();
    s.hardlinkRollbacks = hardlinkRollbacks_.load();
    s.untrackedAlerts = untrackedAlerts_.load();
    s.failedRollbacks = failedRollbacks_.load();
    return s;
}

void RollbackEngine::printAuditSummary() const {
    uint64_t total = totalEvents_.load();
    uint64_t content = contentRollbacks_.load();
    uint64_t perm = permissionRollbacks_.load();
    uint64_t owner = ownershipRollbacks_.load();
    uint64_t del = deletionRollbacks_.load();
    uint64_t hardlink = hardlinkRollbacks_.load();
    uint64_t untracked = untrackedAlerts_.load();
    uint64_t failed = failedRollbacks_.load();
    uint64_t cacheHits = 0, cacheMisses = 0;
    vault_.getHashCacheStats(cacheHits, cacheMisses);
    uint64_t totalBlocked = content + perm + owner + del + hardlink;
    uint64_t totalAttempts = totalBlocked + failed;
    double successRate = totalAttempts > 0
        ? (100.0 * static_cast<double>(totalBlocked) / static_cast<double>(totalAttempts))
        : 100.0;

    std::cout << "\n=============================================================\n";
    std::cout << "            PHOENIX-LINUX SECURITY AUDIT REPORT              \n";
    std::cout << "=============================================================\n";
    std::cout << "  * Total Kernel Events Processed   : " << total << "\n";
    std::cout << "  * Content Tampering Blocked       : " << content << "\n";
    std::cout << "  * Permission Tampering Reverted   : " << perm << "\n";
    std::cout << "  * Ownership Tampering Reverted    : " << owner << "\n";
    std::cout << "  * Deletions / Moves Resurrected   : " << del << "\n";
    std::cout << "  * Hardlink Tampering Blocked      : " << hardlink << "\n";
    std::cout << "  * Untracked New Files Alerted     : " << untracked << "\n";
    std::cout << "  * Hash Cache Hits / Misses        : " << cacheHits << " / " << cacheMisses << "\n";
    std::cout << "  * Failed Rollbacks                : " << failed << "\n";
    std::cout << "  -----------------------------------------------------------\n";
    std::cout << "  * Total Attacks Neutralized       : " << totalBlocked << "\n";
    std::cout << "  * Defense Success Rate            : " << std::fixed << std::setprecision(1) << successRate << "%\n";
    std::cout << "=============================================================\n\n";
}

void RollbackEngine::saveAuditReport(const std::string& reportPath) const {
    const std::string& targetPath = reportPath.empty() ? auditLogPath_ : reportPath;
    if (targetPath.empty()) return;

    int fd = open(targetPath.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    fchmod(fd, 0600);

    uint64_t content = contentRollbacks_.load();
    uint64_t perm = permissionRollbacks_.load();
    uint64_t owner = ownershipRollbacks_.load();
    uint64_t del = deletionRollbacks_.load();
    uint64_t hardlink = hardlinkRollbacks_.load();
    uint64_t untracked = untrackedAlerts_.load();
    uint64_t failed = failedRollbacks_.load();

    std::ostringstream out;
    out << "=== Phoenix-Linux Shutdown Summary (" << utcTimestampIso() << ") ===\n"
        << "Content Rollbacks: " << content << "\n"
        << "Permission Rollbacks: " << perm << "\n"
        << "Ownership Rollbacks: " << owner << "\n"
        << "Deletion/Move Resurrections: " << del << "\n"
        << "Hardlink Tampering Blocked: " << hardlink << "\n"
        << "Untracked File Alerts: " << untracked << "\n"
        << "Failed Rollbacks: " << failed << "\n"
        << "Total Attacks Neutralized: " << (content + perm + owner + del + hardlink) << "\n"
        << "============================================================\n\n";
    std::string summary = out.str();
    ssize_t written = write(fd, summary.data(), summary.size());
    (void)written;
    close(fd);
}

void RollbackEngine::saveAuditJson(const std::string& reportPath) const {
    if (reportPath.empty()) return;

    uint64_t total = totalEvents_.load();
    uint64_t content = contentRollbacks_.load();
    uint64_t perm = permissionRollbacks_.load();
    uint64_t owner = ownershipRollbacks_.load();
    uint64_t del = deletionRollbacks_.load();
    uint64_t hardlink = hardlinkRollbacks_.load();
    uint64_t untracked = untrackedAlerts_.load();
    uint64_t failed = failedRollbacks_.load();
    uint64_t cacheHits = 0, cacheMisses = 0;
    vault_.getHashCacheStats(cacheHits, cacheMisses);
    uint64_t totalBlocked = content + perm + owner + del + hardlink;
    uint64_t totalAttempts = totalBlocked + failed;
    double successRate = totalAttempts > 0
        ? (100.0 * static_cast<double>(totalBlocked) / static_cast<double>(totalAttempts))
        : 100.0;

    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"phoenix-linux.audit.v1\",\n"
        << "  \"generated_at\": \"" << utcTimestampIso() << "\",\n"
        << "  \"auto_rollback\": " << (autoRollback_ ? "true" : "false") << ",\n"
        << "  \"events\": {\n"
        << "    \"total\": " << total << ",\n"
        << "    \"content_rollbacks\": " << content << ",\n"
        << "    \"permission_rollbacks\": " << perm << ",\n"
        << "    \"ownership_rollbacks\": " << owner << ",\n"
        << "    \"deletion_rollbacks\": " << del << ",\n"
        << "    \"hardlink_rollbacks\": " << hardlink << ",\n"
        << "    \"untracked_alerts\": " << untracked << ",\n"
        << "    \"failed_rollbacks\": " << failed << "\n"
        << "  },\n"
        << "  \"hash_cache\": {\n"
        << "    \"hits\": " << cacheHits << ",\n"
        << "    \"misses\": " << cacheMisses << "\n"
        << "  },\n"
        << "  \"total_attacks_neutralized\": " << totalBlocked << ",\n"
        << "  \"defense_success_rate\": " << std::fixed << std::setprecision(1) << successRate << "\n"
        << "}\n";
    std::string data = out.str();

    std::string tmpPath = reportPath + ".tmp";
    int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    fchmod(fd, 0600);

    size_t written = 0;
    bool ok = true;
    while (written < data.size()) {
        ssize_t w = write(fd, data.data() + written, data.size() - written);
        if (w <= 0) {
            ok = false;
            break;
        }
        written += static_cast<size_t>(w);
    }
    if (ok) fsync(fd);
    close(fd);
    if (!ok) {
        unlink(tmpPath.c_str());
        return;
    }
    if (rename(tmpPath.c_str(), reportPath.c_str()) != 0) {
        unlink(tmpPath.c_str());
        return;
    }
    fsyncParentDir(reportPath);
}

bool RollbackEngine::restoreContentAndMetadata(const std::string& filepath, const FileMetadata& baseline) {
    if (!vault_.verifyBackupIntegrity(filepath, baseline)) {
        appendAuditEvent("VAULT_TAMPER", filepath, "REFUSED_POISONED_BACKUP");
        failedRollbacks_++;
        return false;
    }

    std::string backupPath = vault_.getVaultBackupPath(filepath);
    fs::path parentDir = fs::path(filepath).parent_path();
    std::error_code ec;
    if (!parentDir.empty() && !fs::exists(parentDir, ec)) {
        if (!vault_.ensureMonitoredDirectory(parentDir.string())) {
            Logger::critical("Refused to recreate unsafe parent directory " + parentDir.string());
            failedRollbacks_++;
            return false;
        }
        if (watcher_) {
            watcher_->addWatch(Vault::normalizeDir(parentDir.string()), true);
        }
    }

    int srcFd = vault_.openVaultFile(backupPath, O_RDONLY | O_NONBLOCK);
    if (srcFd < 0) {
        Logger::critical("Cannot open verified vault backup: " + backupPath);
        failedRollbacks_++;
        return false;
    }

    std::string tempPath = filepath + ".phoenix_tmp." + generateSecureHexSuffix();
    registerTempPath(tempPath);
    int dstFd = vault_.openMonitoredFile(tempPath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (dstFd < 0) {
        unregisterTempPath(tempPath);
        close(srcFd);
        Logger::critical("Failed to create secure staging file " + tempPath);
        failedRollbacks_++;
        return false;
    }

    struct stat tempSt {};
    if (fstat(dstFd, &tempSt) == 0) {
        recordTempIdentity(tempPath, static_cast<uint64_t>(tempSt.st_dev), static_cast<uint64_t>(tempSt.st_ino));
    }

    char buffer[8192];
    ssize_t n = 0;
    bool copyOk = true;
    while ((n = read(srcFd, buffer, sizeof(buffer))) > 0) {
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(dstFd, buffer + written, static_cast<size_t>(n - written));
            if (w <= 0) {
                copyOk = false;
                break;
            }
            written += w;
        }
        if (!copyOk) break;
    }
    if (n < 0) copyOk = false;
    close(srcFd);

    if (!copyOk) {
        close(dstFd);
        unlink(tempPath.c_str());
        unregisterTempPath(tempPath);
        Logger::critical("Failed copying vault bytes for " + filepath);
        failedRollbacks_++;
        return false;
    }

    // chown before chmod, otherwise chown clears SUID/SGID bits
    if (fchown(dstFd, baseline.uid, baseline.gid) != 0) {
        // fine when running unprivileged; chmod below still applies
    }
    if (fchmod(dstFd, baseline.permissions) != 0) {
        Logger::warn("Warning: Could not restore exact chmod permissions on " + filepath);
    }

    fsync(dstFd);
    close(dstFd);

    if (std::rename(tempPath.c_str(), filepath.c_str()) != 0) {
        unlink(tempPath.c_str());
        unregisterTempPath(tempPath);
        Logger::critical("Atomic rename rollback failed on " + filepath);
        failedRollbacks_++;
        return false;
    }
    unregisterTempPath(tempPath);
    fsyncParentDir(filepath);

    Logger::restore("PHOENIX RESURRECTION COMPLETE: Restored authentic state for: " + filepath);
    return true;
}

bool RollbackEngine::restoreMetadataFd(const std::string& filepath,
                                       const FileMetadata& baseline,
                                       bool fixOwner,
                                       bool fixPerm) {
    int fd = vault_.openMonitoredFile(filepath, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        // Path is gone or no longer a regular file, do a full restore instead
        return restoreContentAndMetadata(filepath, baseline);
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return restoreContentAndMetadata(filepath, baseline);
    }

    bool ok = true;
    // ownership first, then permissions (keeps SUID/SGID)
    if (fixOwner) {
        Logger::warn("OWNERSHIP TAMPER DETECTED: Restoring uid/gid for " + filepath);
        if (fchown(fd, baseline.uid, baseline.gid) != 0) {
            Logger::warn("Could not reset fchown on " + filepath + " (requires root)");
            ok = false;
        } else {
            ownershipRollbacks_++;
            appendAuditEvent("OWNER_TAMPER", filepath, "RESTORED");
        }
    }
    if (fixPerm) {
        Logger::warn("PERMISSION TAMPER DETECTED: Restoring permissions for " + filepath);
        if (fchmod(fd, baseline.permissions) != 0) {
            Logger::warn("Could not reset fchmod on " + filepath);
            ok = false;
        } else {
            permissionRollbacks_++;
            appendAuditEvent("PERM_TAMPER", filepath, "RESTORED");
        }
    }

    close(fd);
    if (!ok) {
        failedRollbacks_++;
        appendAuditEvent("META_TAMPER", filepath, "RESTORE_FAILED");
    }
    return ok;
}

bool RollbackEngine::restoreDirectoryTree(const std::string& dirPath) {
    auto entries = vault_.getBaselinesUnderDir(dirPath);
    if (entries.empty()) {
        return false;
    }

    struct stat dirSt {};
    if (lstat(dirPath.c_str(), &dirSt) == 0 && !S_ISDIR(dirSt.st_mode)) {
        if (unlink(dirPath.c_str()) != 0) {
            Logger::critical("Failed to remove non-directory at protected directory path: " + dirPath);
            return false;
        }
    }
    if (!vault_.ensureMonitoredDirectory(dirPath)) {
        Logger::critical("Refused to recreate unsafe protected directory: " + dirPath);
        return false;
    }
    if (watcher_) {
        watcher_->addWatch(Vault::normalizeDir(dirPath), true);
    }

    bool allOk = true;
    for (const auto& meta : entries) {
        bool restored = false;
        {
            std::lock_guard<std::mutex> childLock(stripeFor(meta.path));
            restored = restoreContentAndMetadata(meta.path, meta);
        }
        if (restored) {
            deletionRollbacks_++;
            appendAuditEvent("DIR_RESURRECT", meta.path, "RESTORED");
        } else {
            allOk = false;
        }
    }
    return allOk;
}

void RollbackEngine::scanDirectoryForUntracked(const std::string& dirPath) {
    std::error_code ec;
    if (!fs::exists(dirPath, ec) || !fs::is_directory(dirPath, ec)) return;

    try {
        for (const auto& entry : fs::recursive_directory_iterator(
                 dirPath, fs::directory_options::skip_permission_denied)) {
            std::string entryPath = Vault::normalizeNoFollow(entry.path().string());
            if (vault_.isInsideVault(entryPath)) continue;
            if (entry.is_directory()) continue;

            FileMetadata tmp;
            if (!vault_.getBaseline(entryPath, tmp)) {
                untrackedAlerts_++;
                Logger::warn("UNTRACKED FILE DETECTED (not in baseline): " + entryPath);
                appendAuditEvent("UNTRACKED_FILE", entryPath, "ALERTED");
            }
        }
    } catch (const std::exception& e) {
        Logger::warn("Untracked dir scan error on " + dirPath + ": " + std::string(e.what()));
    }
}

void RollbackEngine::reconcileAll(const std::vector<std::string>& monitoredRoots) {
    std::vector<std::string> normRoots;
    normRoots.reserve(monitoredRoots.size());
    for (const auto& r : monitoredRoots) {
        normRoots.push_back(Vault::normalizeDir(r));
    }

    auto all = vault_.getAllBaselines();
    for (const auto& meta : all) {
        std::string matchedRoot;
        for (const auto& root : normRoots) {
            if (Vault::isPathUnder(meta.path, root)) {
                matchedRoot = root;
                break;
            }
        }
        if (matchedRoot.empty()) continue;

        // Check parent directories under the root. A directory swapped for a symlink,
        // file or FIFO while the daemon was stopped has to be removed before restore.
        fs::path rel = fs::path(meta.path).lexically_relative(matchedRoot);
        fs::path cur = matchedRoot;
        for (const auto& part : rel.parent_path()) {
            cur /= part;
            struct stat st;
            if (lstat(cur.c_str(), &st) == 0 && !S_ISDIR(st.st_mode)) {
                if (S_ISLNK(st.st_mode)) {
                    Logger::critical("SYMLINKED PARENT DIRECTORY DETECTED: " + cur.string());
                } else {
                    Logger::critical("NON-DIRECTORY PARENT DETECTED: " + cur.string());
                }
                if (autoRollback_) {
                    unlink(cur.c_str());
                    if (vault_.ensureMonitoredDirectory(cur.string())) {
                        if (watcher_) watcher_->addWatch(Vault::normalizeDir(cur.string()), true);
                    }
                }
            }
        }

        bool hashMismatch = false, permMismatch = false, ownerMismatch = false, hardlinkMismatch = false;
        if (!vault_.verifyIntegrity(meta.path, hashMismatch, permMismatch, ownerMismatch, hardlinkMismatch)) {
            continue;
        }
        if (hashMismatch || hardlinkMismatch) {
            if (hardlinkMismatch) {
                Logger::critical("RECONCILE HARDLINK TAMPER DETECTED: " + meta.path);
            } else {
                Logger::critical("RECONCILE TAMPER DETECTED: " + meta.path);
            }
            if (autoRollback_) {
                if (restoreContentAndMetadata(meta.path, meta)) {
                    contentRollbacks_++;
                    if (hardlinkMismatch) hardlinkRollbacks_++;
                    appendAuditEvent(hardlinkMismatch ? "RECONCILE_HARDLINK" : "RECONCILE_CONTENT", meta.path, "RESTORED");
                }
            } else {
                appendAuditEvent(hardlinkMismatch ? "RECONCILE_HARDLINK" : "RECONCILE_CONTENT", meta.path, "DETECTED_ONLY");
            }
        } else if (permMismatch || ownerMismatch) {
            Logger::warn("RECONCILE METADATA DRIFT: " + meta.path);
            if (autoRollback_) {
                restoreMetadataFd(meta.path, meta, ownerMismatch, permMismatch);
            } else {
                appendAuditEvent("RECONCILE_META", meta.path, "DETECTED_ONLY");
            }
        }
    }
}

bool RollbackEngine::autoHeal(const std::string& filepath, uint32_t inotifyMask) {
    std::string normPath = Vault::normalizeNoFollow(filepath);
    if (vault_.isInsideVault(normPath) || isInternalTempPath(normPath)) {
        return true;
    }

    const bool isDirEvent = (inotifyMask & IN_ISDIR) != 0;
    std::unique_lock<std::mutex> pathLock(stripeFor(normPath), std::defer_lock);
    std::unique_lock<std::mutex> dirLock(dirRestoreMutex_, std::defer_lock);
    if (isDirEvent) {
        dirLock.lock();
    } else {
        pathLock.lock();
    }
    totalEvents_++;

    // Directory deleted or moved away
    if ((inotifyMask & IN_ISDIR) && (inotifyMask & (IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM | IN_MOVE_SELF))) {
        auto children = vault_.getBaselinesUnderDir(normPath);
        if (!children.empty()) {
            Logger::critical("DIRECTORY TAMPER DETECTED: Protected directory removed/moved: " + normPath);
            if (!autoRollback_) {
                appendAuditEvent("DIR_REMOVED", normPath, "DETECTED_ONLY");
                return true;
            }
            return restoreDirectoryTree(normPath);
        }
        return true;
    }

    // New or moved-in directory: check its contents
    if ((inotifyMask & IN_ISDIR) && (inotifyMask & (IN_CREATE | IN_MOVED_TO))) {
        scanDirectoryForUntracked(normPath);
        return true;
    }

    FileMetadata baseline;
    if (!vault_.getBaseline(normPath, baseline)) {
        // Warn on close-write/move-in, and on special files at create time.
        // (CREATE+CLOSE_WRITE would alert twice otherwise.)
        if (!(inotifyMask & IN_ISDIR)) {
            bool isFinalWriteOrMove = (inotifyMask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0;
            bool isSpecialCreate = false;
            if (!isFinalWriteOrMove && (inotifyMask & IN_CREATE)) {
                struct stat st;
                if (lstat(normPath.c_str(), &st) == 0 && !S_ISREG(st.st_mode)) {
                    isSpecialCreate = true; // symlink or FIFO
                }
            }
            if (isFinalWriteOrMove || isSpecialCreate) {
                untrackedAlerts_++;
                Logger::warn("UNTRACKED FILE DETECTED (not in baseline): " + normPath);
                appendAuditEvent("UNTRACKED_FILE", normPath, "ALERTED");
            }
        }
        return false;
    }

    if (inotifyMask & (IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM)) {
        Logger::critical("DELETION/MOVE DETECTED: File " + normPath + " was removed or moved!");
        if (!autoRollback_) {
            appendAuditEvent("FILE_REMOVED", normPath, "DETECTED_ONLY");
            return true;
        }
        if (restoreContentAndMetadata(normPath, baseline)) {
            deletionRollbacks_++;
            appendAuditEvent("FILE_REMOVED", normPath, "RESURRECTED");
            return true;
        }
        appendAuditEvent("FILE_REMOVED", normPath, "RESTORE_FAILED");
        return false;
    }

    if (inotifyMask & (IN_CREATE | IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO)) {
        bool hashMismatch = false, permMismatch = false, ownerMismatch = false, hardlinkMismatch = false;
        vault_.verifyIntegrity(normPath, hashMismatch, permMismatch, ownerMismatch, hardlinkMismatch);

        if (!hashMismatch && !permMismatch && !ownerMismatch && !hardlinkMismatch) {
            return true;
        }

        if (hashMismatch || hardlinkMismatch) {
            if (hardlinkMismatch) {
                Logger::critical("HARDLINK TAMPER DETECTED: Restoring a fresh inode for " + normPath);
            } else {
                Logger::critical("TAMPER DETECTED: Unauthorized modification on " + normPath);
            }
            if (!autoRollback_) {
                appendAuditEvent(hardlinkMismatch ? "HARDLINK_TAMPER" : "CONTENT_TAMPER", normPath, "DETECTED_ONLY");
                return true;
            }
            if (restoreContentAndMetadata(normPath, baseline)) {
                contentRollbacks_++;
                if (hardlinkMismatch) hardlinkRollbacks_++;
                appendAuditEvent(hardlinkMismatch ? "HARDLINK_TAMPER" : "CONTENT_TAMPER", normPath, "RESTORED");
                return true;
            }
            appendAuditEvent(hardlinkMismatch ? "HARDLINK_TAMPER" : "CONTENT_TAMPER", normPath, "RESTORE_FAILED");
            return false;
        }

        if (permMismatch || ownerMismatch) {
            if (!autoRollback_) {
                appendAuditEvent("META_TAMPER", normPath, "DETECTED_ONLY");
                return true;
            }
            return restoreMetadataFd(normPath, baseline, ownerMismatch, permMismatch);
        }
    }

    return true;
}
