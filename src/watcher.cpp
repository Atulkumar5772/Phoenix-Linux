#include "watcher.hpp"
#include "vault.hpp"
#include "logger.hpp"
#include <unistd.h>
#include <poll.h>
#include <filesystem>
#include <cstring>
#include <cerrno>
#include <vector>
#include <chrono>

namespace fs = std::filesystem;

Watcher::Watcher() : inotifyFd_(-1) {
    inotifyFd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotifyFd_ < 0) {
        Logger::critical("Failed to initialize Linux inotify kernel subsystem (errno=" + std::to_string(errno) + ")");
    }
}

Watcher::~Watcher() {
    stopWatching();
}

bool Watcher::isValid() const {
    return inotifyFd_ >= 0;
}

void Watcher::removeWatchDescriptor(int wd) {
    std::lock_guard<std::mutex> lock(watchMutex_);
    auto it = watchDescriptors_.find(wd);
    if (it != watchDescriptors_.end()) {
        pathDescriptors_.erase(it->second);
        watchDescriptors_.erase(it);
    }
}

void Watcher::stopWatching() {
    std::lock_guard<std::mutex> lock(watchMutex_);
    if (inotifyFd_ >= 0) {
        for (const auto& [wd, path] : watchDescriptors_) {
            (void)path;
            inotify_rm_watch(inotifyFd_, wd);
        }
        watchDescriptors_.clear();
        pathDescriptors_.clear();
        close(inotifyFd_);
        inotifyFd_ = -1;
    }
}

bool Watcher::addWatch(const std::string& directoryPath, bool recursive) {
    std::lock_guard<std::mutex> lock(watchMutex_);
    std::string normDir = Vault::normalizeDir(directoryPath);
    std::error_code ec;
    if (inotifyFd_ < 0 || !fs::exists(normDir, ec) || !fs::is_directory(normDir, ec)) {
        return false;
    }

    uint32_t mask = IN_CLOSE_WRITE | IN_DELETE | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO |
                    IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF;

    auto attachWatch = [this, mask](const std::string& rawPath) -> bool {
        std::string path = Vault::normalizeDir(rawPath);
        if (pathDescriptors_.find(path) != pathDescriptors_.end()) {
            return true;
        }
        int wd = inotify_add_watch(inotifyFd_, path.c_str(), mask);
        if (wd >= 0) {
            watchDescriptors_[wd] = path;
            pathDescriptors_[path] = wd;
            Logger::info("  [Kernel Watch Attached] " + path + " (wd: " + std::to_string(wd) + ")");
            return true;
        }
        Logger::warn("Could not attach watch to: " + path + " (errno=" + std::to_string(errno) + ")");
        return false;
    };

    if (!attachWatch(normDir)) {
        return false;
    }

    if (recursive) {
        try {
            for (const auto& entry : fs::recursive_directory_iterator(
                     normDir, fs::directory_options::skip_permission_denied)) {
                if (entry.is_directory() && !entry.is_symlink()) {
                    attachWatch(entry.path().string());
                }
            }
        } catch (const std::exception& e) {
            Logger::warn("Recursive watch scan error: " + std::string(e.what()));
        }
    }

    return true;
}

void Watcher::setCallback(EventCallback callback) {
    eventCallback_ = std::move(callback);
}

void Watcher::setOverflowCallback(OverflowCallback callback) {
    overflowCallback_ = std::move(callback);
}

void Watcher::setPeriodicCallback(PeriodicCallback callback, int intervalMs) {
    periodicCallback_ = std::move(callback);
    periodicIntervalMs_ = intervalMs;
}

void Watcher::processEvents(char* buffer, ssize_t numBytes) {
    ssize_t i = 0;
    while (i < numBytes) {
        struct inotify_event* event = reinterpret_cast<struct inotify_event*>(&buffer[i]);

        if (event->mask & IN_Q_OVERFLOW) {
            Logger::critical("Kernel inotify event queue overflowed! Triggering full baseline reconciliation...");
            if (overflowCallback_) {
                overflowCallback_();
            }
            i += sizeof(struct inotify_event) + event->len;
            continue;
        }

        if (event->mask & IN_IGNORED) {
            removeWatchDescriptor(event->wd);
            i += sizeof(struct inotify_event) + event->len;
            continue;
        }

        std::string dirPath;
        bool foundWatch = false;
        {
            std::lock_guard<std::mutex> lock(watchMutex_);
            auto it = watchDescriptors_.find(event->wd);
            if (it != watchDescriptors_.end()) {
                dirPath = it->second;
                foundWatch = true;
            }
        }

        if (foundWatch) {
            if (event->len == 0) {
                // Watch belongs to a directory that was itself deleted or moved
                if (event->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                    removeWatchDescriptor(event->wd);
                    if (eventCallback_) {
                        eventCallback_(dirPath, event->mask | IN_ISDIR);
                    }
                }
            } else {
                std::string name(event->name);
                std::string fullPath = Vault::normalizeNoFollow((fs::path(dirPath) / name).string());

                if ((event->mask & IN_ISDIR) && (event->mask & (IN_CREATE | IN_MOVED_TO))) {
                    addWatch(fullPath, true);
                }

                if (eventCallback_) {
                    eventCallback_(fullPath, event->mask);
                }
            }
        }

        i += sizeof(struct inotify_event) + event->len;
    }
}

void Watcher::startWatching(const volatile sig_atomic_t& runningFlag) {
    if (inotifyFd_ < 0) {
        Logger::critical("Cannot start watching: inotify file descriptor is invalid.");
        return;
    }

    Logger::success("Kernel Inotify Event Loop active. Listening for real-time file tampering...");

    const size_t BUF_LEN = 1024 * (sizeof(struct inotify_event) + 16);
    std::vector<char> buffer(BUF_LEN);

    struct pollfd pfd;
    pfd.fd = inotifyFd_;
    pfd.events = POLLIN;

    auto lastPeriodic = std::chrono::steady_clock::now();
    while (runningFlag) {
        int pollResult = poll(&pfd, 1, 200);

        if (pollResult > 0) {
            if (pfd.revents & POLLIN) {
                ssize_t numBytes = read(inotifyFd_, buffer.data(), buffer.size());
                if (numBytes > 0) {
                    processEvents(buffer.data(), numBytes);
                }
            }
        } else if (pollResult < 0 && errno != EINTR) {
            Logger::critical("Poll error in watcher loop (errno=" + std::to_string(errno) + ")");
            break;
        }

        if (periodicCallback_ && periodicIntervalMs_ > 0) {
            auto now = std::chrono::steady_clock::now();
            if (now - lastPeriodic >= std::chrono::milliseconds(periodicIntervalMs_)) {
                lastPeriodic = now;
                periodicCallback_();
            }
        }
    }

    Logger::info("Exiting Inotify Event Loop cleanly.");
}
