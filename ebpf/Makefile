# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 TraceTree Authors

CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool

# Detect default target architecture for BPF CO-RE (__TARGET_ARCH_arm64 / __TARGET_ARCH_x86)
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),aarch64)
    DEFAULT_ARCH := arm64
else ifeq ($(UNAME_M),arm64)
    DEFAULT_ARCH := arm64
else ifeq ($(UNAME_M),x86_64)
    DEFAULT_ARCH := x86
else
    DEFAULT_ARCH := $(UNAME_M)
endif

ARCH ?= $(DEFAULT_ARCH)

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. -Wall
LOADER_CFLAGS := -g -O2 -Wall -I.
LOADER_LDFLAGS := -lbpf -lelf -lz

.PHONY: all clean

all: tracetree-loader verify_each

# Dump running kernel BTF to vmlinux.h if BTF is present
vmlinux.h:
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then \
		echo "Error: /sys/kernel/btf/vmlinux not found. Kernel BTF required." >&2; \
		exit 1; \
	fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# Compile eBPF program to ELF object
tracetree.bpf.o: tracetree.bpf.c events.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Generate libbpf skeleton header
tracetree.skel.h: tracetree.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# Compile userspace loader
tracetree-loader: loader.c events.h tracetree.skel.h
	$(CC) $(LOADER_CFLAGS) $< -o $@ $(LOADER_LDFLAGS)
	ln -sf tracetree-loader loader

loader: tracetree-loader

verify_each: verify_each.c
	$(CC) $(LOADER_CFLAGS) $< -o $@ $(LOADER_LDFLAGS)

clean:
	rm -f tracetree.bpf.o tracetree.skel.h tracetree-loader loader verify_each vmlinux.h
