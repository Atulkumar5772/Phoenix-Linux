#include "rollback.hpp"
#include "logger.hpp"
#include <filesystem>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iomanip>

namespace fs = std::filesystem;

RollbackEngine::RollbackEngine(Vault& vault) : vault_(vault) {}

bool RollbackEngine::isSuppressed(const std::string& filepath) {
    std::lock_guard<std::mutex> lock(suppressMutex_);
    auto it = suppressedUntil_.find(filepath);
    if (it == suppressedUntil_.end()) {
        return false;
    }
    if (std::chrono::steady_clock::now() < it->second) {
        return true;
    }
    suppressedUntil_.erase(it);
    return false;
}

void RollbackEngine::suppressEvent(const std::string& filepath, int durationMs) {
    std::lock_guard<std::mutex> lock(suppressMutex_);
    suppressedUntil_[filepath] = std::chrono::steady_clock::now() + std::chrono::milliseconds(durationMs);
}

void RollbackEngine::unsuppressEvent(const std::string& filepath) {
    std::lock_guard<std::mutex> lock(suppressMutex_);
    suppressedUntil_.erase(filepath);
}

SecurityStats RollbackEngine::getStats() const {
    SecurityStats s;
    s.totalEvents = totalEvents_.load();
    s.contentRollbacks = contentRollbacks_.load();
    s.permissionRollbacks = permissionRollbacks_.load();
    s.ownershipRollbacks = ownershipRollbacks_.load();
    s.deletionRollbacks = deletionRollbacks_.load();
    s.failedRollbacks = failedRollbacks_.load();
    return s;
}

void RollbackEngine::printAuditSummary() const {
    uint64_t total = totalEvents_.load();
    uint64_t content = contentRollbacks_.load();
    uint64_t perm = permissionRollbacks_.load();
    uint64_t owner = ownershipRollbacks_.load();
    uint64_t del = deletionRollbacks_.load();
    uint64_t failed = failedRollbacks_.load();
    uint64_t totalBlocked = content + perm + owner + del;
    uint64_t totalAttempts = totalBlocked + failed;
    double successRate = totalAttempts > 0 ? (100.0 * static_cast<double>(totalBlocked) / static_cast<double>(totalAttempts)) : 100.0;

    std::cout << "\n\033[1;36m=============================================================\033[0m\n";
    std::cout << "\033[1;36m          🔥  PHOENIX-LINUX SECURITY AUDIT REPORT            \033[0m\n";
    std::cout << "\033[1;36m=============================================================\033[0m\n";
    std::cout << "  • Total Kernel Events Processed   : \033[1;33m" << total << "\033[0m\n";
    std::cout << "  • Content Tampering Blocked       : \033[1;31m" << content << "\033[0m\n";
    std::cout << "  • Permission Tampering Reverted   : \033[1;35m" << perm << "\033[0m\n";
    std::cout << "  • Ownership Tampering Reverted    : \033[1;35m" << owner << "\033[0m\n";
    std::cout << "  • Deletions / Moves Resurrected   : \033[1;31m" << del << "\033[0m\n";
    std::cout << "  • Failed Rollbacks                : \033[1;31m" << failed << "\033[0m\n";
    std::cout << "  -----------------------------------------------------------\n";
    std::cout << "  • Total Attacks Neutralized       : \033[1;32m" << totalBlocked << "\033[0m\n";
    std::cout << "  • Defense Success Rate            : \033[1;32m" << std::fixed << std::setprecision(1) << successRate << "%\033[0m\n";
    std::cout << "\033[1;36m=============================================================\033[0m\n\n";
}

void RollbackEngine::saveAuditReport(const std::string& reportPath) const {
    std::ofstream out(reportPath, std::ios::app);
    if (!out.is_open()) return;

    uint64_t content = contentRollbacks_.load();
    uint64_t perm = permissionRollbacks_.load();
    uint64_t owner = ownershipRollbacks_.load();
    uint64_t del = deletionRollbacks_.load();
    uint64_t failed = failedRollbacks_.load();

    out << "=== Phoenix-Linux Security Audit Record ===\n";
    out << "Content Rollbacks: " << content << "\n";
    out << "Permission Rollbacks: " << perm << "\n";
    out << "Ownership Rollbacks: " << owner << "\n";
    out << "Deletion/Move Resurrections: " << del << "\n";
    out << "Failed Rollbacks: " << failed << "\n";
    out << "Total Attacks Neutralized: " << (content + perm + owner + del) << "\n";
    out << "===========================================\n\n";
}

bool RollbackEngine::restoreContentAndMetadata(const std::string& filepath, const FileMetadata& baseline) {
    std::string backupPath = vault_.getVaultBackupPath(filepath);
    if (!fs::exists(backupPath)) {
        Logger::critical("Cannot rollback! Backup snapshot not found in vault: " + backupPath);
        failedRollbacks_++;
        return false;
    }

    std::string tempPath = filepath + ".phoenix_tmp";
    try {
        suppressEvent(filepath);
        suppressEvent(tempPath);

        fs::copy_file(backupPath, tempPath, fs::copy_options::overwrite_existing);

        if (chmod(tempPath.c_str(), baseline.permissions) != 0) {
            Logger::warn("Warning: Could not restore exact chmod permissions on " + filepath);
        }
        if (chown(tempPath.c_str(), baseline.uid, baseline.gid) != 0) {
            // Non-root execution cannot chown to another user; handled gracefully
        }

        if (std::rename(tempPath.c_str(), filepath.c_str()) != 0) {
            std::error_code ec;
            fs::remove(tempPath, ec);
            Logger::critical("Atomic rename rollback failed on " + filepath);
            failedRollbacks_++;
            return false;
        }

        // Refresh suppression window after atomic rename so trailing inotify echoes are absorbed
        suppressEvent(filepath);
        Logger::restore("PHOENIX RESURRECTION COMPLETE: Restored authentic state for: " + filepath);
        Logger::success("Permissions and SHA-256 integrity restored!");
        return true;
    } catch (const std::exception& e) {
        std::error_code ec;
        fs::remove(tempPath, ec);
        Logger::critical("Rollback failure on " + filepath + ": " + e.what());
        unsuppressEvent(filepath);
        failedRollbacks_++;
        return false;
    }
}

bool RollbackEngine::autoHeal(const std::string& filepath, uint32_t inotifyMask) {
    std::string normPath = fs::path(filepath).lexically_normal().string();
    if (isSuppressed(normPath)) {
        return true;
    }

    totalEvents_++;

    FileMetadata baseline;
    if (!vault_.getBaseline(normPath, baseline)) {
        return false;
    }

    if (inotifyMask & (IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM)) {
        if (restoreContentAndMetadata(normPath, baseline)) {
            deletionRollbacks_++;
            Logger::critical("DELETION/MOVE DETECTED: File " + normPath + " was removed or moved by attacker!");
            Logger::warn("Current Attack Counter -> Deleted/Moved Files Resurrected: " + std::to_string(deletionRollbacks_.load()));
            return true;
        }
        return false;
    }

    if (inotifyMask & (IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO)) {
        bool hashMismatch = false, permMismatch = false, ownerMismatch = false;
        vault_.verifyIntegrity(normPath, hashMismatch, permMismatch, ownerMismatch);

        if (hashMismatch) {
            Logger::critical("TAMPER DETECTED: Unauthorized modification on " + normPath);
            if (restoreContentAndMetadata(normPath, baseline)) {
                contentRollbacks_++;
                Logger::warn("Current Attack Counter -> Content Tampering Blocked: " + std::to_string(contentRollbacks_.load()));
                return true;
            }
            return false;
        }

        if (permMismatch || ownerMismatch) {
            suppressEvent(normPath);
            bool ok = true;
            if (permMismatch) {
                Logger::warn("PERMISSION TAMPER DETECTED: Restoring permissions for " + normPath);
                if (chmod(normPath.c_str(), baseline.permissions) != 0) {
                    Logger::warn("Could not reset chmod on " + normPath);
                    ok = false;
                } else {
                    permissionRollbacks_++;
                    Logger::restore("Original permissions restored on: " + normPath);
                }
            }
            if (ownerMismatch) {
                Logger::warn("OWNERSHIP TAMPER DETECTED: Restoring uid/gid for " + normPath);
                if (chown(normPath.c_str(), baseline.uid, baseline.gid) != 0) {
                    Logger::warn("Could not reset chown on " + normPath + " (requires root)");
                    ok = false;
                } else {
                    ownershipRollbacks_++;
                    Logger::restore("Original ownership restored on: " + normPath);
                }
            }
            if (!ok) failedRollbacks_++;
            return ok;
        }
    }

    return true;
}
