#ifndef WATCHER_HPP
#define WATCHER_HPP

#include <string>
#include <unordered_map>
#include <functional>
#include <atomic>
#include <mutex>
#include <csignal>
#include <sys/inotify.h>

// Callback function type: receives (filepath, inotify_mask)
using EventCallback = std::function<void(const std::string& filepath, uint32_t mask)>;
using OverflowCallback = std::function<void()>;
using PeriodicCallback = std::function<void()>;

class Watcher {
public:
    Watcher();
    ~Watcher();

    // Non-copyable (owns kernel inotify file descriptor)
    Watcher(const Watcher&) = delete;
    Watcher& operator=(const Watcher&) = delete;

    bool isValid() const;

    // Add a directory (and optionally its subdirectories) to inotify watch list.
    // Thread-safe: background rollback workers may attach watches for restored subdirs.
    bool addWatch(const std::string& directoryPath, bool recursive = true);

    // Register callbacks
    void setCallback(EventCallback callback);
    void setOverflowCallback(OverflowCallback callback);
    void setPeriodicCallback(PeriodicCallback callback, int intervalMs);

    // Main event listener loop (runs until runningFlag becomes 0)
    void startWatching(const volatile sig_atomic_t& runningFlag);

    // Stop listening and close inotify file descriptor
    void stopWatching();

private:
    int inotifyFd_;
    std::unordered_map<int, std::string> watchDescriptors_; // wd -> path
    std::unordered_map<std::string, int> pathDescriptors_;  // path -> wd
    std::mutex watchMutex_;
    EventCallback eventCallback_;
    OverflowCallback overflowCallback_;
    PeriodicCallback periodicCallback_;
    int periodicIntervalMs_ = 0;

    void processEvents(char* buffer, ssize_t numBytes);
    void removeWatchDescriptor(int wd);
};

#endif // WATCHER_HPP
