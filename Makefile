UNAME_S := $(shell uname -s)

CC      := cc
CFLAGS  := -std=c11 -O3 -Wall -Wextra -Werror=implicit-function-declaration -MMD -MP \
           -Iinclude -Isrc -Ithird_party/blake3

ifeq ($(UNAME_S),Linux)
    HARDEN_CFLAGS  := -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE
    HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
    CFLAGS  += -D_GNU_SOURCE $(HARDEN_CFLAGS) $(shell pkg-config --cflags openssl libsodium json-c 2>/dev/null)
    LDFLAGS := $(HARDEN_LDFLAGS) $(shell pkg-config --libs openssl libsodium json-c 2>/dev/null || echo "-lcrypto -lsodium -ljson-c") -lpthread -lm
else ifeq ($(UNAME_S),Darwin)
    CFLAGS  += -I/opt/homebrew/opt/openssl/include \
               -I/opt/homebrew/opt/libsodium/include \
               -I/opt/homebrew/opt/json-c/include
    LDFLAGS := /opt/homebrew/opt/openssl/lib/libcrypto.a \
               /opt/homebrew/opt/libsodium/lib/libsodium.a \
               /opt/homebrew/opt/json-c/lib/libjson-c.a \
               -lpthread -lm
else
    LDFLAGS := -lcrypto -lsodium -ljson-c -lpthread -lm
endif

BIN_DIR := bin
OBJ_DIR := build

CORE_SRCS := \
    third_party/blake3/blake3.c \
    src/common/log.c \
    src/common/buffer.c \
    src/common/address.c \
    src/config/config.c \
    src/crypto/crypto_2022.c \
    src/event/loop.c \
    src/server/dns.c \
    src/server/tcp_relay.c \
    src/server/udp_relay.c

MAIN_SRCS := src/main.c
TEST_SRCS := tests/test_server.c

CORE_OBJS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(CORE_SRCS))
MAIN_OBJS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(MAIN_SRCS))
TEST_OBJS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(TEST_SRCS))
DEPS      := $(CORE_OBJS:.o=.d) $(MAIN_OBJS:.o=.d) $(TEST_OBJS:.o=.d)

.PHONY: all test clean install package deb

all: $(BIN_DIR)/ss2022-server $(BIN_DIR)/test_server

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/ss2022-server: $(CORE_OBJS) $(MAIN_OBJS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

$(BIN_DIR)/test_server: $(CORE_OBJS) $(TEST_OBJS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

test: all
	./$(BIN_DIR)/test_server

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR) dist

install: $(BIN_DIR)/ss2022-server
	install -m 0755 $(BIN_DIR)/ss2022-server /usr/local/bin/ss2022-server

package:
	bash scripts/package.sh

deb:
	bash scripts/package.sh --deb

-include $(DEPS)
