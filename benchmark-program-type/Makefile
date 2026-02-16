CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS = -g -O2 -Wall
BPF_TARGET = -target bpf
ARCH_FLAGS = -D__TARGET_ARCH_x86
LIBBPF_INCLUDES = $(shell pkg-config --cflags libbpf 2>/dev/null || echo "-I/usr/include")
INCLUDES = -I../helpers -I$(OUTPUT_DIR) $(LIBBPF_INCLUDES)

OUTPUT_DIR = .output

# Helper source files to link with user programs
HELPER_SRCS = ../helpers/btf_helpers.c ../helpers/trace_helpers.c ../helpers/uprobe_helpers.c

# Find all .bpf.c files
BPF_SRCS := $(wildcard *.bpf.c)
BPF_OBJS := $(addprefix $(OUTPUT_DIR)/, $(BPF_SRCS:.bpf.c=.bpf.o))
SKELS := $(BPF_OBJS:.bpf.o=.skel.h)

# Find all user programs (assumes same name as .bpf.c but without .bpf)
USER_SRCS := $(filter-out %.bpf.c, $(wildcard *.c))
USER_BINS := $(USER_SRCS:.c=)

# Default target
all: $(OUTPUT_DIR) $(BPF_OBJS) $(SKELS) $(USER_BINS)

# Create output directory
$(OUTPUT_DIR):
	mkdir -p $@

# Compile .bpf.c to .bpf.o
$(OUTPUT_DIR)/%.bpf.o: %.bpf.c
	$(CLANG) $(CFLAGS) $(BPF_TARGET) $(INCLUDES) $(ARCH_FLAGS) -c $< -o $@

# Generate .skel.h from .bpf.o
$(OUTPUT_DIR)/%.skel.h: $(OUTPUT_DIR)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# Compile user program (output binary named after the .c program)
%: %.c $(OUTPUT_DIR)/%.skel.h
	gcc $(CFLAGS) $(INCLUDES) $< $(HELPER_SRCS) -o $@ $(shell pkg-config --cflags --libs libbpf) -lelf -lz

# Clean up
clean:
	rm -rf $(OUTPUT_DIR) $(USER_BINS)
