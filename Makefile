CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lssl -lcrypto

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
BIN_DIR = bin

SRCS = $(wildcard $(SRC_DIR)/*.cpp)
OBJS = $(patsubst $(SRC_DIR)/%.cpp, $(BUILD_DIR)/%.o, $(SRCS))
TARGET = $(BIN_DIR)/phoenix-linux

all: $(TARGET)

$(TARGET): $(OBJS) | $(BIN_DIR)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)
	@echo "\033[1;32m[+] Build Successful -> $(TARGET)\033[0m"

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "\033[1;33m[*] Cleaned build artifacts.\033[0m"

install: $(TARGET)
	install -d /usr/local/bin /etc/phoenix-linux /var/lib/phoenix-linux
	install -m 0755 $(TARGET) /usr/local/bin/phoenix-linux
	install -m 0644 config/phoenix.conf /etc/phoenix-linux/phoenix.conf
	@echo "\033[1;32m[+] Installed binary to /usr/local/bin/phoenix-linux\033[0m"

test: $(TARGET)
	bash tests/test_tamper.sh

.PHONY: all clean install test
