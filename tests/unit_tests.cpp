#include "vault.hpp"
#include "rollback.hpp"
#include "config.hpp"
#include "logger.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/inotify.h>

namespace fs = std::filesystem;

namespace {

int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "  [FAIL] " << (msg) << " (" << __FILE__ << ":" << __LINE__ << ")\n"; \
        ++g_failures; \
    } \
} while (0)

struct TempDir {
    std::string path;
    TempDir() {
        std::string tmpl = "/tmp/phoenix_unit_XXXXXX";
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

void writeFile(const std::string& path, const std::string& content, mode_t mode = 0644) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    chmod(path.c_str(), mode);
}

std::string readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void testSha256AndSafeOpen() {
    TempDir tmp;
    std::string abcPath = tmp.path + "/abc.txt";
    writeFile(abcPath, "abc", 0640);

    CHECK(Vault::calculateSHA256(abcPath) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 known vector for 'abc'");

    FileMetadata meta;
    CHECK(Vault::captureMetadata(abcPath, meta), "captureMetadata succeeds on regular file");
    CHECK(meta.permissions == 0640, "captureMetadata records mode 0640");
    CHECK(meta.nlink == 1, "captureMetadata records nlink=1");

    int selfFd = open(abcPath.c_str(), O_RDONLY);
    CHECK(selfFd >= 0, "open abc temp file");
    if (selfFd >= 0) {
        CHECK(Vault::calculateSHA256FromFd(selfFd) == meta.sha256, "calculateSHA256FromFd matches file hash");
        close(selfFd);
    }

    std::string symlinkPath = tmp.path + "/symlink";
    CHECK(symlink(abcPath.c_str(), symlinkPath.c_str()) == 0, "create symlink");
    CHECK(Vault::calculateSHA256(symlinkPath).empty(), "calculateSHA256 refuses symlink (O_NOFOLLOW)");

    CHECK(Vault::isPathUnder("/a/b/c", "/a/b"), "isPathUnder nested true");
    CHECK(Vault::isPathUnder("/a/b", "/a/b"), "isPathUnder equal true");
    CHECK(!Vault::isPathUnder("/a/bc", "/a/b"), "isPathUnder prefix boundary false");
    CHECK(!Vault::isPathUnder("", "/a"), "isPathUnder empty false");
    CHECK(Vault::normalizeDir("/tmp/../tmp") == "/tmp", "normalizeDir lexical/canonical normalization");

    std::cout << "[UNIT] testSha256AndSafeOpen done\n";
}

void testConfigParser() {
    TempDir tmp;
    std::string conf = tmp.path + "/phoenix.conf";
    writeFile(conf,
              "# unit config\n"
              "[general]\n"
              "vault_dir = " + tmp.path + "/vault\n"
              "auto_rollback = false\n"
              "reconcile_interval = 7\n"
              "\n[directories]\n"
              + tmp.path + "/dir1\n" + tmp.path + "/dir2\n",
              0600);

    AppConfig cfg;
    CHECK(ConfigParser::loadConfig(conf, cfg), "ConfigParser loads valid config");
    CHECK(cfg.vaultDir == tmp.path + "/vault", "ConfigParser vault_dir");
    CHECK(cfg.autoRollback == false, "ConfigParser auto_rollback=false");
    CHECK(cfg.reconcileIntervalSec == 7, "ConfigParser reconcile_interval=7");
    CHECK(cfg.monitoredDirectories.size() == 2, "ConfigParser parses two directories");
    if (cfg.monitoredDirectories.size() == 2) {
        CHECK(cfg.monitoredDirectories[1] == tmp.path + "/dir2", "ConfigParser directory order");
    }

    AppConfig missing;
    CHECK(!ConfigParser::loadConfig(tmp.path + "/does-not-exist.conf", missing),
          "ConfigParser returns false for missing file");
    CHECK(missing.reconcileIntervalSec == 30, "missing config retains default reconcile interval");

    std::cout << "[UNIT] testConfigParser done\n";
}

void testVaultHmacHardlinkCache() {
    TempDir tmp;
    std::string vaultDir = tmp.path + "/vault";
    std::string prot = tmp.path + "/protected";
    std::string outside = tmp.path + "/outside";
    fs::create_directories(prot);
    fs::create_directories(outside);
    std::string file = prot + "/app.conf";
    writeFile(file, "BASE_CONFIG=1\n", 0640);
    std::string expectedHash = Vault::calculateSHA256(file);

    {
        Vault v(vaultDir);
        CHECK(v.acquireLock(), "acquire vault lock");
        CHECK(v.initializeBaseline(prot, true), "initialize baseline on fresh vault");
        CHECK(v.getBaselineCount() == 1, "baseline contains one file");
        FileMetadata saved;
        CHECK(v.getBaseline(file, saved), "getBaseline finds protection entry");
        CHECK(saved.sha256 == expectedHash, "baseline hash matches file");
        CHECK(saved.nlink == 1, "baseline persisted nlink=1");
    }

    {
        Vault v2(vaultDir);
        CHECK(v2.acquireLock(), "re-acquire vault lock");
        BaselineLoadStatus st = v2.loadBaselineDb();
        CHECK(st == BaselineLoadStatus::OK, "HMAC-signed baseline loads OK");
        CHECK(v2.hasHmacKeyLoaded(), "HMAC key loaded");
        CHECK(v2.registerMonitoredRoot(prot), "registerMonitoredRoot succeeds");

        std::string keyPath = v2.getVaultAbsDir() + "/.baseline.key";
        struct stat keySt {};
        CHECK(stat(keyPath.c_str(), &keySt) == 0, "baseline key file exists");
        CHECK((keySt.st_mode & 0777) == 0600, "baseline key permissions are 0600");

        bool h = false, p = false, o = false, hl = false;
        CHECK(v2.verifyIntegrity(file, h, p, o, hl), "verifyIntegrity finds baseline entry");
        CHECK(!h && !p && !o && !hl, "clean file verifies with no mismatches");

        uint64_t h0 = 0, m0 = 0, h1 = 0, m1 = 0, h2 = 0, m2 = 0;
        std::string cacheFile = prot + "/cache_probe.conf";
        writeFile(cacheFile, "CACHE_PROBE=1\n", 0644);
        v2.getHashCacheStats(h0, m0);
        FileMetadata cached;
        CHECK(v2.captureMetadataCached(cacheFile, cached), "first captureMetadataCached succeeds");
        v2.getHashCacheStats(h1, m1);
        CHECK(v2.captureMetadataCached(cacheFile, cached), "second captureMetadataCached succeeds");
        v2.getHashCacheStats(h2, m2);
        CHECK(m1 == m0 + 1, "cold cache lookup is a miss");
        CHECK(h2 == h1 + 1, "warm cache lookup is a hit");

        std::string extLink = tmp.path + "/external_hardlink";
        CHECK(link(file.c_str(), extLink.c_str()) == 0, "create external hardlink");
        CHECK(v2.verifyIntegrity(file, h, p, o, hl), "verifyIntegrity runs after hardlink");
        CHECK(!h, "content hash unchanged on bare hardlink");
        CHECK(hl, "link-count increase detected as hardlink mismatch");

        int fd = v2.openMonitoredFile(file, O_RDONLY);
        CHECK(fd >= 0, "openMonitoredFile opens clean file");
        if (fd >= 0) close(fd);

        std::string evilLink = prot + "/evil_link";
        CHECK(symlink("/etc/passwd", evilLink.c_str()) == 0, "create monitored symlink");
        fd = v2.openMonitoredFile(evilLink, O_RDONLY);
        CHECK(fd < 0, "openMonitoredFile rejects symlink final component");
        if (fd >= 0) close(fd);

        fd = Vault::openBeneath(prot, tmp.path + "/outside/file", O_RDONLY);
        CHECK(fd < 0, "openBeneath rejects path outside root");
        if (fd >= 0) close(fd);

        CHECK(v2.ensureMonitoredDirectory(prot + "/nested/sub"), "ensureMonitoredDirectory creates safe nested dirs");
        CHECK(fs::is_directory(prot + "/nested/sub"), "nested directory exists after ensure");
        CHECK(!v2.ensureMonitoredDirectory(tmp.path + "/outside/evil"), "ensureMonitoredDirectory rejects outside path");

        std::string sigPath = v2.getVaultAbsDir() + "/.baseline.sha256";
        writeFile(sigPath, "hmac-sha256:" + std::string(64, '0') + "\n", 0600);
        Vault v3(vaultDir);
        CHECK(v3.loadBaselineDb() == BaselineLoadStatus::CORRUPTED,
              "forged HMAC signature fails closed");
    }

    std::cout << "[UNIT] testVaultHmacHardlinkCache done\n";
}

void testRollbackEngineAndJsonAudit() {
    TempDir tmp;
    std::string vaultDir = tmp.path + "/vault";
    std::string prot = tmp.path + "/protected";
    fs::create_directories(prot);
    std::string file = prot + "/service.conf";
    writeFile(file, "SERVICE=ground_truth\n", 0640);

    Vault vault(vaultDir);
    CHECK(vault.acquireLock(), "rollback test: lock vault");
    CHECK(vault.initializeBaseline(prot, true), "rollback test: baseline initialized");

    RollbackEngine engine(vault, nullptr, true, tmp.path + "/audit.log");

    writeFile(file, "SERVICE=evil\n", 0640);
    CHECK(engine.autoHeal(file, IN_CLOSE_WRITE), "autoHeal handles content tamper");
    CHECK(readFile(file) == "SERVICE=ground_truth\n", "content restored to baseline");
    CHECK(engine.getStats().contentRollbacks >= 1, "content rollback counter incremented");

    CHECK(unlink(file.c_str()) == 0, "unlink monitored file");
    CHECK(engine.autoHeal(file, IN_DELETE), "autoHeal handles deletion");
    CHECK(readFile(file) == "SERVICE=ground_truth\n", "deleted file resurrected");
    CHECK(engine.getStats().deletionRollbacks >= 1, "deletion rollback counter incremented");

    std::string extLink = tmp.path + "/ext_link";
    CHECK(link(file.c_str(), extLink.c_str()) == 0, "create external hardlink for rollback test");
    writeFile(extLink, "SERVICE=hardlink_evil\n", 0640);
    CHECK(engine.autoHeal(file, IN_CLOSE_WRITE), "autoHeal handles hardlink write");
    CHECK(readFile(file) == "SERVICE=ground_truth\n", "hardlink tamper restored content");
    struct stat st {};
    CHECK(lstat(file.c_str(), &st) == 0 && st.st_nlink == 1, "restored file uses fresh single-link inode");
    CHECK(engine.getStats().hardlinkRollbacks >= 1, "hardlink rollback counter incremented");

    std::string auditJson = tmp.path + "/audit.json";
    engine.saveAuditJson(auditJson);
    std::string json = readFile(auditJson);
    CHECK(json.find("\"schema\": \"phoenix-linux.audit.v1\"") != std::string::npos,
          "JSON audit contains schema id");
    CHECK(json.find("\"hardlink_rollbacks\"") != std::string::npos,
          "JSON audit contains hardlink counter");
    CHECK(json.find("\"defense_success_rate\"") != std::string::npos,
          "JSON audit contains success rate");

    std::cout << "[UNIT] testRollbackEngineAndJsonAudit done\n";
}

} // namespace

int main() {
    Logger::setSilent(true);
    std::cout << "[UNIT] Phoenix-Linux C++ unit test suite\n";
    testSha256AndSafeOpen();
    testConfigParser();
    testVaultHmacHardlinkCache();
    testRollbackEngineAndJsonAudit();

    if (g_failures == 0) {
        std::cout << "[PASS] All C++ unit tests passed.\n";
        return 0;
    }
    std::cerr << "[FAIL] " << g_failures << " unit test assertion(s) failed.\n";
    return 1;
}
