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
HARDEN_LDFLAGS += -Wl,-z,relro -Wl,-z,now
endif

OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)

# `make STATIC=1` links a fully static binary (Linux only): no shared libraries
# are needed at run time. It is still a PIE (-static-pie), so ASLR applies.
# Needs the static OpenSSL library (libcrypto.a, part of libssl-dev /
# openssl-devel / openssl-libs-static) and static libc/libstdc++
# (glibc-static and libstdc++-static on Fedora/RHEL).
ifeq ($(STATIC),1)
ifeq ($(shell uname -s),Darwin)
$(error STATIC=1 is not supported on macOS, which has no static system libraries)
endif
HARDEN_LDFLAGS += -static-pie
OPENSSL_LIBS   := $(shell pkg-config --static --libs libcrypto 2>/dev/null || echo "-lcrypto -ldl -pthread")
else
ifneq ($(shell uname -s),Darwin)
HARDEN_LDFLAGS += -pie
endif
OPENSSL_LIBS   := $(shell pkg-config --libs   libcrypto 2>/dev/null || echo "-lcrypto")
endif

$(TARGET): $(SRCS) src/checksum.h
	$(CXX) $(CXXFLAGS) $(HARDEN_CXXFLAGS) $(OPENSSL_CFLAGS) -o $@ $(SRCS) $(HARDEN_LDFLAGS) $(OPENSSL_LIBS)

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: install clean
