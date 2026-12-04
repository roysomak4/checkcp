CXX      ?= g++
CXXFLAGS  = -std=c++17 -O2 -Wall -Wextra -Isrc -pthread
TARGET    = checkcp
SRCS      = src/main.cpp src/checksum.cpp

# Hardening: stack protector, bounds-checked libc calls, position-independent
# executable, and (on ELF systems) full RELRO.
HARDEN_CXXFLAGS = -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE
HARDEN_LDFLAGS  =
ifneq ($(shell uname -s),Darwin)
# macOS links PIE by default and has no RELRO.
HARDEN_LDFLAGS += -pie -Wl,-z,relro -Wl,-z,now
endif

OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs   libcrypto 2>/dev/null || echo "-lcrypto")

$(TARGET): $(SRCS) src/checksum.h
	$(CXX) $(CXXFLAGS) $(HARDEN_CXXFLAGS) $(OPENSSL_CFLAGS) -o $@ $(SRCS) $(HARDEN_LDFLAGS) $(OPENSSL_LIBS)

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: install clean
