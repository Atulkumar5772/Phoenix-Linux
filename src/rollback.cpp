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

namespace fs = std::filesystem;

namespace {
std::string generateSecureHexSuffix() {
    unsigned char buf[8];
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        // Fallback using time + pid if RAND_bytes ever fails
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

bool RollbackEngine::isInternalTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    return activeTempPaths_.find(path) != activeTempPaths_.end();
}

void RollbackEngine::registerTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    activeTempPaths_.insert(path);
}

void RollbackEngine::unregisterTempPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(tempMutex_);
    activeTempPaths_.erase(path);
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
    uint64_t untracked = untrackedAlerts_.load();
    uint64_t failed = failedRollbacks_.load();
    uint64_t totalBlocked = content + perm + owner + del;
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
    std::cout << "  * Untracked New Files Alerted     : " << untracked << "\n";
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
    uint64_t untracked = untrackedAlerts_.load();
    uint64_t failed = failedRollbacks_.load();

    std::ostringstream out;
    out << "=== Phoenix-Linux Shutdown Summary (" << utcTimestampIso() << ") ===\n"
        << "Content Rollbacks: " << content << "\n"
        << "Permission Rollbacks: " << perm << "\n"
        << "Ownership Rollbacks: " << owner << "\n"
        << "Deletion/Move Resurrections: " << del << "\n"
        << "Untracked File Alerts: " << untracked << "\n"
        << "Failed Rollbacks: " << failed << "\n"
        << "Total Attacks Neutralized: " << (content + perm + owner + del) << "\n"
        << "============================================================\n\n";
    std::string summary = out.str();
    ssize_t written = write(fd, summary.data(), summary.size());
    (void)written;
    close(fd);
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
        if (!fs::create_directories(parentDir, ec) && ec) {
            Logger::critical("Failed to recreate parent directory " + parentDir.string() + ": " + ec.message());
            failedRollbacks_++;
            return false;
        }
        if (watcher_) {
            watcher_->addWatch(parentDir.string(), true);
        }
    }

    int srcFd = open(backupPath.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (srcFd < 0) {
        Logger::critical("Cannot open verified vault backup: " + backupPath);
        failedRollbacks_++;
        return false;
    }

    std::string tempPath = filepath + ".phoenix_tmp." + generateSecureHexSuffix();
    registerTempPath(tempPath);
    int dstFd = open(tempPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (dstFd < 0) {
        unregisterTempPath(tempPath);
        close(srcFd);
        Logger::critical("Failed to create secure staging file " + tempPath);
        failedRollbacks_++;
        return false;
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

    // Apply ownership FIRST, then permissions SECOND so SUID/SGID bits are preserved
    if (fchown(dstFd, baseline.uid, baseline.gid) != 0) {
        // Non-root execution cannot fchown to another user; handled gracefully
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
    int fd = open(filepath.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        // File may have been swapped with a symlink or removed; fall back to full atomic restore
        return restoreContentAndMetadata(filepath, baseline);
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return restoreContentAndMetadata(filepath, baseline);
    }

    bool ok = true;
    // Ownership FIRST, permissions SECOND (preserves SUID/SGID)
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

    std::error_code ec;
    fs::create_directories(dirPath, ec);
    if (watcher_) {
        watcher_->addWatch(dirPath, true);
    }

    bool allOk = true;
    for (const auto& meta : entries) {
        if (restoreContentAndMetadata(meta.path, meta)) {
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

        // Check every intermediate directory component under matchedRoot for symlink swap
        fs::path rel = fs::path(meta.path).lexically_relative(matchedRoot);
        fs::path cur = matchedRoot;
        for (const auto& part : rel.parent_path()) {
            cur /= part;
            struct stat st;
            if (lstat(cur.c_str(), &st) == 0 && S_ISLNK(st.st_mode)) {
                Logger::critical("SYMLINKED PARENT DIRECTORY DETECTED: " + cur.string());
                if (autoRollback_) {
                    unlink(cur.c_str());
                    std::error_code ec;
                    fs::create_directories(cur, ec);
                    if (watcher_) watcher_->addWatch(cur.string(), true);
                }
            }
        }

        bool hashMismatch = false, permMismatch = false, ownerMismatch = false;
        if (!vault_.verifyIntegrity(meta.path, hashMismatch, permMismatch, ownerMismatch)) {
            continue;
        }
        if (hashMismatch) {
            Logger::critical("RECONCILE TAMPER DETECTED: " + meta.path);
            if (autoRollback_) {
                if (restoreContentAndMetadata(meta.path, meta)) {
                    contentRollbacks_++;
                    appendAuditEvent("RECONCILE_CONTENT", meta.path, "RESTORED");
                }
            } else {
                appendAuditEvent("RECONCILE_CONTENT", meta.path, "DETECTED_ONLY");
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

    totalEvents_++;

    // Directory deletion / move-away recovery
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

    // Newly created or moved-in directory: scan contents for untracked files
    if ((inotifyMask & IN_ISDIR) && (inotifyMask & (IN_CREATE | IN_MOVED_TO))) {
        scanDirectoryForUntracked(normPath);
        return true;
    }

    FileMetadata baseline;
    if (!vault_.getBaseline(normPath, baseline)) {
        // Alert on newly created/written/moved-in files (avoid double-alerting on CREATE+CLOSE_WRITE)
        if (!(inotifyMask & IN_ISDIR)) {
            bool isFinalWriteOrMove = (inotifyMask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0;
            bool isSpecialCreate = false;
            if (!isFinalWriteOrMove && (inotifyMask & IN_CREATE)) {
                struct stat st;
                if (lstat(normPath.c_str(), &st) == 0 && !S_ISREG(st.st_mode)) {
                    isSpecialCreate = true; // Symlink or FIFO created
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
        bool hashMismatch = false, permMismatch = false, ownerMismatch = false;
        vault_.verifyIntegrity(normPath, hashMismatch, permMismatch, ownerMismatch);

        if (!hashMismatch && !permMismatch && !ownerMismatch) {
            return true;
        }

        if (hashMismatch) {
            Logger::critical("TAMPER DETECTED: Unauthorized modification on " + normPath);
            if (!autoRollback_) {
                appendAuditEvent("CONTENT_TAMPER", normPath, "DETECTED_ONLY");
                return true;
            }
            if (restoreContentAndMetadata(normPath, baseline)) {
                contentRollbacks_++;
                appendAuditEvent("CONTENT_TAMPER", normPath, "RESTORED");
                return true;
            }
            appendAuditEvent("CONTENT_TAMPER", normPath, "RESTORE_FAILED");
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
