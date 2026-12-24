#include "vault.hpp"
#include "rollback.hpp"
#include "logger.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <unistd.h>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

struct TempDir {
    std::string path;
    TempDir() {
        std::string tmpl = "/tmp/phoenix_bench_XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* created = mkdtemp(buf.data());
        if (!created) {
            std::cerr << "mkdtemp failed\n";
            std::exit(1);
        }
        path = created;
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void die(const std::string& msg) {
    std::cerr << "[BENCH FAIL] " << msg << "\n";
    std::exit(1);
}

void writeFile(const std::string& path, const std::string& content, mode_t mode = 0644) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    chmod(path.c_str(), mode);
}

double msBetween(Clock::time_point start, Clock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

} // namespace

int main() {
    Logger::setSilent(true);

    TempDir tmp;
    const std::string root = tmp.path;

    std::cout << "\n";
    std::cout << "=============================================================\n";
    std::cout << "            PHOENIX-LINUX PERFORMANCE BENCHMARK              \n";
    std::cout << "=============================================================\n";

    // 1. SHA-256 throughput on a 4 MiB file
    const size_t bigSize = 4 * 1024 * 1024;
    std::string bigContent(bigSize, '\0');
    for (size_t i = 0; i < bigContent.size(); ++i) {
        bigContent[i] = static_cast<char>((i * 31u + 7u) & 0xFFu);
    }
    const std::string bigPath = root + "/big.bin";
    writeFile(bigPath, bigContent, 0600);

    const int hashIterations = 3;
    auto hashStart = Clock::now();
    std::string lastHash;
    for (int i = 0; i < hashIterations; ++i) {
        lastHash = Vault::calculateSHA256(bigPath);
        if (lastHash.empty()) die("SHA-256 benchmark failed");
    }
    auto hashEnd = Clock::now();
    double hashMs = msBetween(hashStart, hashEnd);
    double hashMBps = (static_cast<double>(bigSize) * hashIterations / (1024.0 * 1024.0)) / (hashMs / 1000.0);

    // 2. Hash cache warm lookup latency
    const std::string cacheDir = root + "/cache_protected";
    fs::create_directories(cacheDir);
    const std::string cacheFile = cacheDir + "/probe.conf";
    writeFile(cacheFile, "CACHE_PROBE=1\n", 0644);
    Vault cacheVault(root + "/vault_cache");
    FileMetadata cacheMeta;
    if (!cacheVault.captureMetadataCached(cacheFile, cacheMeta)) {
        die("hash cache warm-up failed");
    }
    const int cacheIterations = 2000;
    auto cacheStart = Clock::now();
    for (int i = 0; i < cacheIterations; ++i) {
        if (!cacheVault.captureMetadataCached(cacheFile, cacheMeta)) {
            die("hash cache lookup failed");
        }
    }
    auto cacheEnd = Clock::now();
    double cacheUsPerOp = (msBetween(cacheStart, cacheEnd) * 1000.0) / cacheIterations;

    // 3. Baseline initialization for 100 small files
    const int fileCount = 100;
    const std::string protectedDir = root + "/protected";
    fs::create_directories(protectedDir);
    for (int i = 0; i < fileCount; ++i) {
        std::string name = protectedDir + "/file_" + std::to_string(i) + ".conf";
        writeFile(name, "KEY_" + std::to_string(i) + "=ground_truth_value_" + std::to_string(i) + "\n", 0640);
    }

    Vault vault(root + "/vault");
    if (!vault.acquireLock()) die("vault lock acquisition failed");
    auto initStart = Clock::now();
    if (!vault.initializeBaseline(protectedDir, true)) die("baseline initialization failed");
    auto initEnd = Clock::now();
    double initMs = msBetween(initStart, initEnd);
    if (vault.getBaselineCount() != static_cast<size_t>(fileCount)) {
        die("unexpected baseline entry count");
    }

    // 4. Cold vs warm integrity verification (fresh Vault with empty hash cache)
    Vault verifyVault(root + "/vault");
    if (verifyVault.loadBaselineDb() != BaselineLoadStatus::OK) {
        die("baseline reload failed");
    }
    if (!verifyVault.registerMonitoredRoot(protectedDir)) {
        die("registerMonitoredRoot failed");
    }
    auto allEntries = verifyVault.getAllBaselines();

    auto verifyPass = [&]() -> bool {
        for (const auto& meta : allEntries) {
            bool h = false, p = false, o = false, hl = false;
            if (!verifyVault.verifyIntegrity(meta.path, h, p, o, hl)) return false;
            if (h || p || o || hl) return false;
        }
        return true;
    };

    auto coldStart = Clock::now();
    if (!verifyPass()) die("cold verify pass failed");
    auto coldEnd = Clock::now();
    double coldMs = msBetween(coldStart, coldEnd);

    auto warmStart = Clock::now();
    if (!verifyPass()) die("warm verify pass failed");
    auto warmEnd = Clock::now();
    double warmMs = msBetween(warmStart, warmEnd);
    double coldFps = (static_cast<double>(fileCount) * 1000.0) / std::max(coldMs, 0.001);
    double warmFps = (static_cast<double>(fileCount) * 1000.0) / std::max(warmMs, 0.001);

    // 5. HMAC-signed baseline load latency
    const int loadIterations = 20;
    Vault loadVault(root + "/vault");
    auto loadStart = Clock::now();
    for (int i = 0; i < loadIterations; ++i) {
        if (loadVault.loadBaselineDb() != BaselineLoadStatus::OK) {
            die("HMAC baseline load benchmark failed");
        }
    }
    auto loadEnd = Clock::now();
    double loadMsPerOp = msBetween(loadStart, loadEnd) / loadIterations;

    // 6. Auto-heal restore latency
    RollbackEngine engine(vault, nullptr, true, root + "/bench-audit.log");
    const std::string healFile = protectedDir + "/file_0.conf";
    const int healIterations = 20;
    auto healStart = Clock::now();
    for (int i = 0; i < healIterations; ++i) {
        writeFile(healFile, "TAMPERED=" + std::to_string(i) + "\n", 0640);
        if (!engine.autoHeal(healFile, IN_CLOSE_WRITE)) {
            die("autoHeal benchmark failed");
        }
    }
    auto healEnd = Clock::now();
    double healMsPerOp = msBetween(healStart, healEnd) / healIterations;

    auto fmt = [](double value) {
        std::ostringstream ss;
        ss << std::fixed << std::setprecision(2) << value;
        return ss.str();
    };
    auto row = [](const std::string& label, const std::string& value) {
        std::cout << "  " << std::left << std::setw(40) << label << ": " << value << "\n";
    };

    row("SHA-256 throughput (4 MiB x " + std::to_string(hashIterations) + ")",
        fmt(hashMBps) + " MB/s (" + fmt(hashMs) + " ms total)");
    row("Hash cache warm lookup (" + std::to_string(cacheIterations) + " ops)",
        fmt(cacheUsPerOp) + " us/op");
    row("Baseline scan+snapshot (" + std::to_string(fileCount) + " files)",
        fmt(initMs) + " ms");
    row("Verify cold (" + std::to_string(fileCount) + " files)",
        fmt(coldMs) + " ms (" + fmt(coldFps) + " files/s)");
    row("Verify warm (" + std::to_string(fileCount) + " files)",
        fmt(warmMs) + " ms (" + fmt(warmFps) + " files/s)");
    row("HMAC baseline load (" + std::to_string(fileCount) + " entries)",
        fmt(loadMsPerOp) + " ms/load (" + std::to_string(loadIterations) + " runs)");
    row("Auto-heal restore latency (" + std::to_string(healIterations) + " runs)",
        fmt(healMsPerOp) + " ms/restore");
    std::cout << "=============================================================\n";
    std::cout << "[PASS] Phoenix-Linux benchmark suite completed.\n";
    return 0;
}
