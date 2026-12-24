#include "logger.hpp"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <mutex>
#include <atomic>
#include <unistd.h>

namespace {
std::mutex g_logMutex;
std::atomic<bool> g_logSilent{false};
}

#define RESET   "\033[0m"
#define RED     "\033[1;31m"
#define GREEN   "\033[1;32m"
#define YELLOW  "\033[1;33m"
#define BLUE    "\033[1;34m"
#define CYAN    "\033[1;36m"
#define BOLD    "\033[1m"

std::string Logger::getCurrentTime() {
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    struct tm tmBuf {};
    localtime_r(&in_time_t, &tmBuf);
    std::stringstream ss;
    ss << std::put_time(&tmBuf, "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

void Logger::setSilent(bool silent) {
    g_logSilent.store(silent, std::memory_order_relaxed);
}

void Logger::log(LogLevel level, const std::string& message) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_logSilent.load(std::memory_order_relaxed)) return;
    std::string timestamp = getCurrentTime();
    const bool useColor = (isatty(STDOUT_FILENO) == 1);

    auto c = [useColor](const char* code) -> const char* {
        return useColor ? code : "";
    };

    switch (level) {
        case LogLevel::INFO:
            std::cout << c(BLUE) << "[" << timestamp << "] [INFO] " << c(RESET) << message << std::endl;
            break;
        case LogLevel::WARN:
            std::cout << c(YELLOW) << "[" << timestamp << "] [WARN] " << c(RESET) << message << std::endl;
            break;
        case LogLevel::CRITICAL:
            std::cout << c(RED) << "[" << timestamp << "] [CRITICAL] " << c(RESET) << c(BOLD) << message << c(RESET) << std::endl;
            break;
        case LogLevel::RESTORE:
            std::cout << c(CYAN) << "[" << timestamp << "] [RESTORE] " << c(RESET) << message << std::endl;
            break;
        case LogLevel::SUCCESS:
            std::cout << c(GREEN) << "[" << timestamp << "] [SUCCESS] " << c(RESET) << message << std::endl;
            break;
    }
}

void Logger::info(const std::string& msg)     { log(LogLevel::INFO, msg); }
void Logger::warn(const std::string& msg)     { log(LogLevel::WARN, msg); }
void Logger::critical(const std::string& msg) { log(LogLevel::CRITICAL, msg); }
void Logger::restore(const std::string& msg)  { log(LogLevel::RESTORE, msg); }
void Logger::success(const std::string& msg)  { log(LogLevel::SUCCESS, msg); }

void Logger::banner() {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_logSilent.load(std::memory_order_relaxed)) return;
    const bool useColor = (isatty(STDOUT_FILENO) == 1);
    if (useColor) std::cout << CYAN;
    std::cout << R"(
  ____  _                      _         _     _                  
 |  _ \| |__   ___   ___ _ __ (_)_  __  | |   (_)_ __  _   ___  __
 | |_) | '_ \ / _ \ / _ \ '_ \| \ \/ /  | |   | | '_ \| | | \ \/ /
 |  __/| | | | (_) |  __/ | | | |>  <   | |___| | | | | |_| |>  < 
 |_|   |_| |_|\___/ \___|_| |_|_/_/\_\  |_____|_|_| |_|\__,_/_/\_\
)";
    if (useColor) std::cout << RESET << BOLD;
    std::cout << " [ Phoenix-Linux: Kernel inotify Integrity & Self-Healing Daemon ]\n";
    if (useColor) std::cout << RESET;
    std::cout << "-------------------------------------------------------------------\n" << std::flush;
}
