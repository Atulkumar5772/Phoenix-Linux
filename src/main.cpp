#include "logger.hpp"
#include "vault.hpp"
#include "watcher.hpp"
#include "rollback.hpp"
#include "config.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <csignal>
#include <filesystem>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <cerrno>

namespace fs = std::filesystem;

constexpr const char* PHOENIX_VERSION = "2.2.0";

volatile sig_atomic_t g_running = 1;

void signalHandler(int signum) {
    if (signum == SIGINT || signum == SIGTERM) {
        g_running = 0;
    }
}

void installSignalHandlers() {
    struct sigaction sa {};
    sa.sa_handler = signalHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Disable SA_RESTART so blocking syscalls interrupt immediately on SIGTERM/SIGINT
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
}

void printHelp() {
    Logger::banner();
    std::cout << "Usage: ./bin/phoenix-linux [OPTIONS]\n\n";
    std::cout << "Modes:\n";
    std::cout << "  (default)              Run the real-time inotify self-healing daemon\n";
    std::cout << "  --status               Show vault/baseline/daemon status and exit\n";
    std::cout << "  --verify               One-shot read-only integrity + snapshot verification and exit\n";
    std::cout << "  --json                 JSON output for --status / --verify\n\n";
    std::cout << "Options:\n";
    std::cout << "  -c, --config <file>    Path to configuration file (default: config/phoenix.conf)\n";
    std::cout << "  -d, --dir <path>       Direct single directory to monitor\n";
    std::cout << "  --rebaseline           Discard existing baseline DB and re-snapshot current files\n";
    std::cout << "  --audit-json <file>    Path for JSON shutdown audit (default: phoenix-audit.json)\n";
    std::cout << "  -h, --help             Show this help menu\n";
    std::cout << "  -v, --version          Show version information\n\n";
    std::cout << "Exit codes:\n";
    std::cout << "  0 success / clean; 1 error / tamper or baseline corruption detected\n\n";
}

namespace {

std::string utcTimestampIso() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    struct tm tmBuf {};
    gmtime_r(&t, &tmBuf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmBuf);
    return std::string(buf);
}

std::string jsonEscape(const std::string& s) {
    std::ostringstream out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    out << static_cast<char>(c);
                }
                break;
        }
    }
    return out.str();
}

std::string baselineStatusToString(BaselineLoadStatus st) {
    switch (st) {
        case BaselineLoadStatus::OK: return "ok";
        case BaselineLoadStatus::NOT_FOUND: return "not_found";
        case BaselineLoadStatus::CORRUPTED: return "corrupted";
    }
    return "unknown";
}

bool isDaemonRunning(const std::string& vaultAbsDir) {
    std::string lockPath = (fs::path(vaultAbsDir) / ".phoenix.lock").string();
    int fd = open(lockPath.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    bool running = false;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) running = true;
    } else {
        flock(fd, LOCK_UN);
    }
    close(fd);
    return running;
}

size_t countSnapshots(const std::string& vaultAbsDir) {
    fs::path snapDir = fs::path(vaultAbsDir) / "snapshots";
    std::error_code ec;
    if (!fs::exists(snapDir, ec) || !fs::is_directory(snapDir, ec)) return 0;
    size_t count = 0;
    try {
        for (const auto& entry : fs::recursive_directory_iterator(
                 snapDir, fs::directory_options::skip_permission_denied)) {
            std::error_code fec;
            if (entry.is_regular_file(fec)) count++;
        }
    } catch (...) {
        // best effort, only used for status output
    }
    return count;
}

int runStatus(const AppConfig& config, const std::string& configFile, bool jsonOutput) {
    Vault vault(config.vaultDir, false);
    BaselineLoadStatus st = vault.loadBaselineDb();
    std::string vaultAbs = vault.getVaultAbsDir();
    std::string statusStr = baselineStatusToString(st);
    struct stat keySt {};
    std::string keyPath = (fs::path(vaultAbs) / ".baseline.key").string();
    bool keyPresent = (lstat(keyPath.c_str(), &keySt) == 0);
    bool daemonRunning = isDaemonRunning(vaultAbs);
    size_t snapshotCount = countSnapshots(vaultAbs);
    bool openat2 = Vault::openat2Available();

    std::vector<std::string> roots;
    roots.reserve(config.monitoredDirectories.size());
    for (const auto& dir : config.monitoredDirectories) {
        roots.push_back(Vault::normalizeDir(dir));
    }

    if (jsonOutput) {
        std::cout << "{\n"
                  << "  \"schema\": \"phoenix-linux.status.v1\",\n"
                  << "  \"version\": \"" << PHOENIX_VERSION << "\",\n"
                  << "  \"generated_at\": \"" << utcTimestampIso() << "\",\n"
                  << "  \"config_file\": \"" << jsonEscape(configFile) << "\",\n"
                  << "  \"vault_dir\": \"" << jsonEscape(vaultAbs) << "\",\n"
                  << "  \"baseline_status\": \"" << statusStr << "\",\n"
                  << "  \"hmac_verified\": " << (st == BaselineLoadStatus::OK ? "true" : "false") << ",\n"
                  << "  \"hmac_key_present\": " << (keyPresent ? "true" : "false") << ",\n"
                  << "  \"baseline_entries\": " << vault.getBaselineCount() << ",\n"
                  << "  \"snapshots\": " << snapshotCount << ",\n"
                  << "  \"daemon_running\": " << (daemonRunning ? "true" : "false") << ",\n"
                  << "  \"openat2_available\": " << (openat2 ? "true" : "false") << ",\n"
                  << "  \"auto_rollback\": " << (config.autoRollback ? "true" : "false") << ",\n"
                  << "  \"reconcile_interval_seconds\": " << config.reconcileIntervalSec << ",\n"
                  << "  \"monitored_directories\": [";
        for (size_t i = 0; i < roots.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << "\"" << jsonEscape(roots[i]) << "\"";
        }
        std::cout << "]\n}\n";
    } else {
        std::cout << "Phoenix-Linux Status\n"
                  << "  Version            : " << PHOENIX_VERSION << "\n"
                  << "  Config File        : " << configFile << "\n"
                  << "  Vault Directory    : " << vaultAbs << "\n"
                  << "  Baseline Status    : " << statusStr
                  << " (" << vault.getBaselineCount() << " entries)\n"
                  << "  HMAC Verified      : " << (st == BaselineLoadStatus::OK ? "yes" : "no") << "\n"
                  << "  HMAC Key Present   : " << (keyPresent ? "yes" : "no") << "\n"
                  << "  Snapshots          : " << snapshotCount << "\n"
                  << "  Daemon Running     : " << (daemonRunning ? "yes" : "no") << "\n"
                  << "  openat2 Available  : " << (openat2 ? "yes" : "no") << "\n"
                  << "  Auto Rollback      : " << (config.autoRollback ? "enabled" : "disabled") << "\n"
                  << "  Reconcile Interval : " << config.reconcileIntervalSec << "s\n"
                  << "  Monitored Dirs     : ";
        if (roots.empty()) {
            std::cout << "(none)\n";
        } else {
            for (size_t i = 0; i < roots.size(); ++i) {
                if (i > 0) std::cout << ", ";
                std::cout << roots[i];
            }
            std::cout << "\n";
        }
    }
    return (st == BaselineLoadStatus::CORRUPTED) ? 1 : 0;
}

struct VerifyMismatch {
    std::string path;
    bool hash = false;
    bool permission = false;
    bool ownership = false;
    bool hardlink = false;
    bool backup = false;
};

int runVerify(const AppConfig& config, const std::string& configFile, bool jsonOutput) {
    Vault vault(config.vaultDir, false);
    BaselineLoadStatus st = vault.loadBaselineDb();
    bool openat2 = Vault::openat2Available();

    if (st != BaselineLoadStatus::OK) {
        if (jsonOutput) {
            std::cout << "{\n"
                      << "  \"schema\": \"phoenix-linux.verify.v1\",\n"
                      << "  \"version\": \"" << PHOENIX_VERSION << "\",\n"
                      << "  \"generated_at\": \"" << utcTimestampIso() << "\",\n"
                      << "  \"config_file\": \"" << jsonEscape(configFile) << "\",\n"
                      << "  \"vault_dir\": \"" << jsonEscape(vault.getVaultAbsDir()) << "\",\n"
                      << "  \"openat2_available\": " << (openat2 ? "true" : "false") << ",\n"
                      << "  \"baseline_status\": \"" << baselineStatusToString(st) << "\",\n"
                      << "  \"clean\": false,\n"
                      << "  \"error\": \"baseline database "
                      << (st == BaselineLoadStatus::NOT_FOUND ? "not found" : "corrupted/tampered") << "\",\n"
                      << "  \"entries_checked\": 0,\n"
                      << "  \"mismatches\": []\n"
                      << "}\n";
        } else {
            std::cerr << "Phoenix-Linux Verify: baseline " << baselineStatusToString(st)
                      << ". Run once with --rebaseline if intentional.\n";
        }
        return 1;
    }

    bool rootsValid = true;
    for (const auto& dir : config.monitoredDirectories) {
        if (!vault.registerMonitoredRoot(dir)) rootsValid = false;
    }

    auto all = vault.getAllBaselines();
    uint64_t hashCount = 0, permCount = 0, ownerCount = 0, hardlinkCount = 0, backupCount = 0;
    std::vector<VerifyMismatch> mismatches;

    for (const auto& meta : all) {
        bool hashM = false, permM = false, ownerM = false, hardlinkM = false;
        bool found = vault.verifyIntegrity(meta.path, hashM, permM, ownerM, hardlinkM);
        if (!found) hashM = true;
        bool backupOk = vault.verifyBackupIntegrity(meta.path, meta);
        if (!backupOk) backupCount++;
        if (hashM) hashCount++;
        if (permM) permCount++;
        if (ownerM) ownerCount++;
        if (hardlinkM) hardlinkCount++;
        if (hashM || permM || ownerM || hardlinkM || !backupOk) {
            VerifyMismatch m;
            m.path = meta.path;
            m.hash = hashM;
            m.permission = permM;
            m.ownership = ownerM;
            m.hardlink = hardlinkM;
            m.backup = !backupOk;
            mismatches.push_back(std::move(m));
        }
    }

    bool clean = rootsValid && hashCount == 0 && permCount == 0 &&
                 ownerCount == 0 && hardlinkCount == 0 && backupCount == 0;

    if (jsonOutput) {
        std::cout << "{\n"
                  << "  \"schema\": \"phoenix-linux.verify.v1\",\n"
                  << "  \"version\": \"" << PHOENIX_VERSION << "\",\n"
                  << "  \"generated_at\": \"" << utcTimestampIso() << "\",\n"
                  << "  \"config_file\": \"" << jsonEscape(configFile) << "\",\n"
                  << "  \"vault_dir\": \"" << jsonEscape(vault.getVaultAbsDir()) << "\",\n"
                  << "  \"openat2_available\": " << (openat2 ? "true" : "false") << ",\n"
                  << "  \"baseline_status\": \"ok\",\n"
                  << "  \"monitored_roots_valid\": " << (rootsValid ? "true" : "false") << ",\n"
                  << "  \"entries_checked\": " << all.size() << ",\n"
                  << "  \"clean\": " << (clean ? "true" : "false") << ",\n"
                  << "  \"summary\": {\n"
                  << "    \"hash_mismatches\": " << hashCount << ",\n"
                  << "    \"permission_mismatches\": " << permCount << ",\n"
                  << "    \"ownership_mismatches\": " << ownerCount << ",\n"
                  << "    \"hardlink_mismatches\": " << hardlinkCount << ",\n"
                  << "    \"vault_backup_mismatches\": " << backupCount << "\n"
                  << "  },\n"
                  << "  \"mismatches\": [";
        for (size_t i = 0; i < mismatches.size(); ++i) {
            const auto& m = mismatches[i];
            if (i > 0) std::cout << ",";
            std::cout << "\n    {\"path\": \"" << jsonEscape(m.path) << "\""
                      << ", \"hash\": " << (m.hash ? "true" : "false")
                      << ", \"permission\": " << (m.permission ? "true" : "false")
                      << ", \"ownership\": " << (m.ownership ? "true" : "false")
                      << ", \"hardlink\": " << (m.hardlink ? "true" : "false")
                      << ", \"vault_backup\": " << (m.backup ? "true" : "false") << "}";
        }
        if (!mismatches.empty()) std::cout << "\n  ";
        std::cout << "]\n}\n";
    } else {
        std::cout << "Phoenix-Linux Integrity Verification\n"
                  << "  Vault Directory     : " << vault.getVaultAbsDir() << "\n"
                  << "  Entries Checked     : " << all.size() << "\n"
                  << "  Clean               : " << (clean ? "YES" : "NO") << "\n"
                  << "  Hash Mismatches     : " << hashCount << "\n"
                  << "  Permission Mismatch : " << permCount << "\n"
                  << "  Ownership Mismatch  : " << ownerCount << "\n"
                  << "  Hardlink Mismatch   : " << hardlinkCount << "\n"
                  << "  Vault Backup Bad    : " << backupCount << "\n";
        if (!rootsValid) {
            std::cout << "  Monitored Roots     : INVALID (check config / vault overlap)\n";
        }
        for (const auto& m : mismatches) {
            std::cout << "  [MISMATCH] " << m.path << " (";
            bool first = true;
            auto addReason = [&](bool flag, const char* label) {
                if (!flag) return;
                if (!first) std::cout << ",";
                std::cout << label;
                first = false;
            };
            addReason(m.hash, "hash");
            addReason(m.permission, "permission");
            addReason(m.ownership, "ownership");
            addReason(m.hardlink, "hardlink");
            addReason(m.backup, "vault_backup");
            std::cout << ")\n";
        }
    }
    return clean ? 0 : 1;
}

} // namespace

int main(int argc, char* argv[]) {
    installSignalHandlers();

    std::string configFile = "config/phoenix.conf";
    bool explicitConfig = false;
    bool rebaseline = false;
    bool modeStatus = false;
    bool modeVerify = false;
    bool jsonOutput = false;
    std::string auditJsonPath = "phoenix-audit.json";
    std::string cliOverrideDir = "";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printHelp();
            return 0;
        } else if (arg == "-v" || arg == "--version") {
            std::cout << "Phoenix-Linux v" << PHOENIX_VERSION
                      << " (Linux Kernel inotify & Self-Healing Daemon)\n";
            return 0;
        } else if (arg == "--rebaseline") {
            rebaseline = true;
        } else if (arg == "--status") {
            modeStatus = true;
        } else if (arg == "--verify") {
            modeVerify = true;
        } else if (arg == "--json") {
            jsonOutput = true;
        } else if (arg == "--audit-json") {
            if (i + 1 >= argc) {
                Logger::critical("Missing argument for " + arg);
                return 1;
            }
            auditJsonPath = argv[++i];
        } else if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                Logger::critical("Missing argument for " + arg);
                return 1;
            }
            configFile = argv[++i];
            explicitConfig = true;
        } else if (arg == "-d" || arg == "--dir") {
            if (i + 1 >= argc) {
                Logger::critical("Missing argument for " + arg);
                return 1;
            }
            cliOverrideDir = argv[++i];
        } else {
            Logger::critical("Unknown CLI option: " + arg);
            printHelp();
            return 1;
        }
    }

    if (modeStatus && modeVerify) {
        std::cerr << "Error: --status and --verify cannot be combined.\n";
        return 1;
    }
    if (jsonOutput && !modeStatus && !modeVerify) {
        std::cerr << "Error: --json is only valid with --status or --verify.\n";
        return 1;
    }
    if ((modeStatus || modeVerify) && rebaseline) {
        std::cerr << "Error: --rebaseline cannot be combined with --status or --verify.\n";
        return 1;
    }
    if (modeStatus || modeVerify) {
        Logger::setSilent(true);
    }

    // Load config first (silent in status/verify modes)
    AppConfig config;
    bool loaded = ConfigParser::loadConfig(configFile, config);
    if (explicitConfig && !loaded) {
        if (modeStatus || modeVerify) {
            std::cerr << "Error: explicitly specified config file could not be loaded: " << configFile << "\n";
        } else {
            Logger::critical("Explicitly specified config file could not be loaded: " + configFile);
        }
        return 1;
    }
    if (!cliOverrideDir.empty()) {
        config.monitoredDirectories.clear();
        config.monitoredDirectories.push_back(cliOverrideDir);
    }
    if (config.monitoredDirectories.empty() && !modeStatus) {
        if (modeVerify) {
            std::cerr << "Error: no monitored directories configured.\n";
        } else {
            Logger::critical("No monitored directories configured.");
        }
        return 1;
    }

    if (modeStatus) {
        return runStatus(config, configFile, jsonOutput);
    }
    if (modeVerify) {
        return runVerify(config, configFile, jsonOutput);
    }

    Logger::banner();
    Logger::info("Starting Phoenix-Linux Autonomous Security Daemon...");

    if (Vault::openat2Available()) {
        Logger::info("openat2 path resolution active (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS).");
    } else {
        Logger::warn("openat2 unavailable on this kernel; using openat()+O_NOFOLLOW fallback.");
    }

    // Exit early if inotify is not available
    Watcher watcher;
    if (!watcher.isValid()) {
        return 1;
    }

    // Take the vault lock and load the signed baseline. Refuse to run if it is corrupted.
    Vault vault(config.vaultDir);
    if (!vault.acquireLock()) {
        return 1;
    }
    BaselineLoadStatus loadStatus = vault.loadBaselineDb();
    if (loadStatus == BaselineLoadStatus::CORRUPTED && !rebaseline) {
        Logger::critical("Refusing to start with corrupted/tampered baseline DB! Inspect vault or pass --rebaseline.");
        return 1;
    }
    if (rebaseline) {
        Logger::warn("--rebaseline flag active: rebuilding trusted baseline from current disk state.");
        vault.clearBaseline();
    }

    const bool allowNewFiles = (loadStatus == BaselineLoadStatus::NOT_FOUND || rebaseline);

    size_t activeDirs = 0;
    for (const auto& dir : config.monitoredDirectories) {
        if (!vault.initializeBaseline(dir, allowNewFiles)) {
            Logger::critical("Failed to initialize baseline for: " + dir);
            continue;
        }
        if (!watcher.addWatch(dir, true)) {
            Logger::critical("Failed to attach kernel watch for: " + dir);
            continue;
        }
        activeDirs++;
    }

    if (activeDirs == 0) {
        Logger::critical("Zero monitored directories could be initialized or watched. Exiting.");
        return 1;
    }

    // Start rollback engine and reconcile anything changed while we were stopped
    RollbackEngine rollback(vault, &watcher, config.autoRollback, "phoenix-audit.log");
    rollback.reconcileAll(config.monitoredDirectories);
    rollback.startWorkers();

    // Hook up inotify, overflow and periodic reconcile callbacks
    watcher.setCallback([&rollback](const std::string& filepath, uint32_t mask) {
        rollback.enqueueEvent(filepath, mask);
    });
    watcher.setOverflowCallback([&rollback, &config]() {
        rollback.reconcileSynchronized(config.monitoredDirectories);
    });
    watcher.setPeriodicCallback([&rollback, &config]() {
        rollback.reconcileSynchronized(config.monitoredDirectories);
    }, config.reconcileIntervalSec * 1000);

    // Run until SIGINT/SIGTERM
    watcher.startWatching(g_running);

    // Drain workers, print summary, write text and JSON audit reports
    rollback.shutdown();
    rollback.printAuditSummary();
    rollback.saveAuditReport("phoenix-audit.log");
    rollback.saveAuditJson(auditJsonPath);

    Logger::success("Phoenix-Linux shut down safely. Audit reports saved to phoenix-audit.log and " + auditJsonPath + ".");
    return 0;
}
