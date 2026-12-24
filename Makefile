CXX ?= g++
PREFIX ?= /usr/local
DESTDIR ?=
SYSTEMD_UNIT_DIR ?= /etc/systemd/system
VERSION ?= 2.2.0

OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -MMD -MP -Iinclude $(OPENSSL_CFLAGS) \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now -pthread $(OPENSSL_LIBS)
TEST_CXXFLAGS = $(filter-out -MMD -MP,$(CXXFLAGS))

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
BIN_DIR = bin

SRCS = $(wildcard $(SRC_DIR)/*.cpp)
OBJS = $(patsubst $(SRC_DIR)/%.cpp, $(BUILD_DIR)/%.o, $(SRCS))
LIB_OBJS = $(filter-out $(BUILD_DIR)/main.o,$(OBJS))
DEPS = $(OBJS:.o=.d)
TARGET = $(BIN_DIR)/phoenix-linux
UNIT_TEST_BIN = $(BIN_DIR)/phoenix-unit-tests
BENCH_BIN = $(BIN_DIR)/phoenix-benchmark

all: $(TARGET)

$(TARGET): $(OBJS) | $(BIN_DIR)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)
	@echo "[+] Build Successful -> $(TARGET)"

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(UNIT_TEST_BIN): tests/unit_tests.cpp $(LIB_OBJS) | $(BIN_DIR)
	$(CXX) $(TEST_CXXFLAGS) tests/unit_tests.cpp $(LIB_OBJS) -o $@ $(LDFLAGS)
	@echo "[+] Build Successful -> $(UNIT_TEST_BIN)"

$(BENCH_BIN): tests/benchmark.cpp $(LIB_OBJS) | $(BIN_DIR)
	$(CXX) $(TEST_CXXFLAGS) tests/benchmark.cpp $(LIB_OBJS) -o $@ $(LDFLAGS)
	@echo "[+] Build Successful -> $(BENCH_BIN)"

unit-test: $(UNIT_TEST_BIN)
	./$(UNIT_TEST_BIN)

bench: $(BENCH_BIN)
	./$(BENCH_BIN)

test: $(TARGET) $(UNIT_TEST_BIN)
	./$(UNIT_TEST_BIN)
	bash tests/test_tamper.sh
	bash tests/test_phase2.sh
	bash tests/test_cli.sh

fuzz: $(TARGET)
	bash tests/fuzz_tamper.sh

demo: $(TARGET)
	bash scripts/demo.sh

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)/etc/phoenix-linux $(DESTDIR)/var/lib/phoenix-linux $(DESTDIR)$(SYSTEMD_UNIT_DIR)
	install -m 0755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/phoenix-linux
	install -m 0644 config/phoenix.conf $(DESTDIR)/etc/phoenix-linux/phoenix.conf
	install -m 0644 phoenix-linux.service $(DESTDIR)$(SYSTEMD_UNIT_DIR)/phoenix-linux.service
	@echo "[+] Installed binary, config, and systemd unit."

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/phoenix-linux
	rm -f $(DESTDIR)/etc/phoenix-linux/phoenix.conf
	rm -f $(DESTDIR)$(SYSTEMD_UNIT_DIR)/phoenix-linux.service
	@echo "[+] Uninstalled Phoenix-Linux files."

dist:
	rm -rf dist
	mkdir -p dist
	tar --exclude=./.git --exclude=./build --exclude=./bin --exclude=./dist \
	    --exclude=./.vault --exclude=./phoenix-audit.json --exclude=./phoenix-audit.json.tmp \
	    --exclude=./test_protected --exclude='*.log' --exclude='*.o' \
	    --transform 's,^\./,phoenix-linux-$(VERSION)/,' \
	    -czf dist/phoenix-linux-$(VERSION).tar.gz .
	@echo "[+] Source archive -> dist/phoenix-linux-$(VERSION).tar.gz"

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "[*] Cleaned build artifacts."

distclean: clean
	rm -rf dist

-include $(DEPS)

.PHONY: all clean distclean install uninstall test unit-test bench fuzz demo dist
