CXX ?= g++
PREFIX ?= /usr/local
DESTDIR ?=

OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -MMD -MP -Iinclude $(OPENSSL_CFLAGS) \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now -pthread $(OPENSSL_LIBS)

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
BIN_DIR = bin

SRCS = $(wildcard $(SRC_DIR)/*.cpp)
OBJS = $(patsubst $(SRC_DIR)/%.cpp, $(BUILD_DIR)/%.o, $(SRCS))
DEPS = $(OBJS:.o=.d)
TARGET = $(BIN_DIR)/phoenix-linux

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

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "[*] Cleaned build artifacts."

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)/etc/phoenix-linux $(DESTDIR)/var/lib/phoenix-linux $(DESTDIR)/etc/systemd/system
	install -m 0755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/phoenix-linux
	install -m 0644 config/phoenix.conf $(DESTDIR)/etc/phoenix-linux/phoenix.conf
	install -m 0644 phoenix-linux.service $(DESTDIR)/etc/systemd/system/phoenix-linux.service
	@echo "[+] Installed binary, config, and systemd unit."

test: $(TARGET)
	bash tests/test_tamper.sh

-include $(DEPS)

.PHONY: all clean install test
