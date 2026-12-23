#include "logger.hpp"
#include "vault.hpp"
#include "watcher.hpp"
#include "rollback.hpp"
#include "config.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <csignal>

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
    std::cout << "Options:\n";
    std::cout << "  -c, --config <file>    Path to configuration file (default: config/phoenix.conf)\n";
    std::cout << "  -d, --dir <path>       Direct single directory to monitor\n";
    std::cout << "  --rebaseline           Discard existing baseline DB and re-snapshot current files\n";
    std::cout << "  -h, --help             Show this help menu\n";
    std::cout << "  -v, --version          Show version information\n\n";
}

int main(int argc, char* argv[]) {
    installSignalHandlers();

    std::string configFile = "config/phoenix.conf";
    bool explicitConfig = false;
    bool rebaseline = false;
    std::string cliOverrideDir = "";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printHelp();
            return 0;
        } else if (arg == "-v" || arg == "--version") {
            std::cout << "Phoenix-Linux v2.0.0 (Linux Kernel inotify & Self-Healing Daemon)\n";
            return 0;
        } else if (arg == "--rebaseline") {
            rebaseline = true;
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

    Logger::banner();
    Logger::info("Starting Phoenix-Linux Autonomous Security Daemon...");

    // 1. Load Configuration
    AppConfig config;
    bool loaded = ConfigParser::loadConfig(configFile, config);
    if (explicitConfig && !loaded) {
        Logger::critical("Explicitly specified config file could not be loaded: " + configFile);
        return 1;
    }
    if (!cliOverrideDir.empty()) {
        config.monitoredDirectories.clear();
        config.monitoredDirectories.push_back(cliOverrideDir);
    }
    if (config.monitoredDirectories.empty()) {
        Logger::critical("No monitored directories configured.");
        return 1;
    }

    // 2. Initialize Watcher (fail-fast if kernel inotify init failed)
    Watcher watcher;
    if (!watcher.isValid()) {
        return 1;
    }

    // 3. Acquire single-instance vault lock & load persisted baseline DB (fail-closed on corruption)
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

    // 4. Initialize Rollback Engine & reconcile any offline tampering immediately
    RollbackEngine rollback(vault, &watcher, config.autoRollback, "phoenix-audit.log");
    rollback.reconcileAll(config.monitoredDirectories);

    // 5. Wire Event & Overflow Callbacks (always detect/log even if auto_rollback=false)
    watcher.setCallback([&rollback](const std::string& filepath, uint32_t mask) {
        rollback.autoHeal(filepath, mask);
    });
    watcher.setOverflowCallback([&rollback, &config]() {
        rollback.reconcileAll(config.monitoredDirectories);
    });

    // 6. Start Event Loop
    watcher.startWatching(g_running);

    // 7. Print Security Audit & Save Shutdown Summary
    rollback.printAuditSummary();
    rollback.saveAuditReport("phoenix-audit.log");

    Logger::success("Phoenix-Linux shut down safely. Audit record saved to phoenix-audit.log.");
    return 0;
}
