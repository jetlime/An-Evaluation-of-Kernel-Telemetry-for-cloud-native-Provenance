CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS = -g -O2 -Wall
BPF_TARGET = -target bpf
ARCH_FLAGS = -D__TARGET_ARCH_x86
INCLUDES = -I../helpers -I$(OUTPUT_DIR)

OUTPUT_DIR = .output
PRE_BPF_DIR = .

# Source and object files
BPF_SRCS := $(wildcard $(PRE_BPF_DIR)/*.bpf.c)
BPF_OBJS := $(patsubst $(PRE_BPF_DIR)/%.bpf.c, $(OUTPUT_DIR)/$(PRE_BPF_DIR)/%.bpf.o, $(BPF_SRCS))
SKELS    := $(BPF_OBJS:.bpf.o=.skel.h)

USER_SRCS := $(filter-out %.bpf.c, $(wildcard $(PRE_BPF_DIR)/*.c))
USER_BINS := $(patsubst $(PRE_BPF_DIR)/%.c, $(PRE_BPF_DIR)/%, $(USER_SRCS))

# Default target
all: $(OUTPUT_DIR) $(OUTPUT_DIR)/$(PRE_BPF_DIR) $(BPF_OBJS) $(SKELS) $(USER_BINS)

# Create output directories
$(OUTPUT_DIR):
	mkdir -p $@

$(OUTPUT_DIR)/$(PRE_BPF_DIR):
	mkdir -p $@

# Compile .bpf.c to .bpf.o
$(OUTPUT_DIR)/$(PRE_BPF_DIR)/%.bpf.o: $(PRE_BPF_DIR)/%.bpf.c
	$(CLANG) $(CFLAGS) $(BPF_TARGET) $(INCLUDES) $(ARCH_FLAGS) -c $< -o $@

# Generate .skel.h from .bpf.o
$(OUTPUT_DIR)/$(PRE_BPF_DIR)/%.skel.h: $(OUTPUT_DIR)/$(PRE_BPF_DIR)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# Compile user-space program
$(PRE_BPF_DIR)/%: $(PRE_BPF_DIR)/%.c $(OUTPUT_DIR)/$(PRE_BPF_DIR)/%.skel.h
	gcc $(CFLAGS) $(INCLUDES) $< -o $@ $(shell pkg-config --cflags --libs libbpf) -lelf -lz

# Clean build artifacts
clean:
	rm -rf $(OUTPUT_DIR)
	find . -maxdepth 1 -type f ! -name '*.c' ! -name 'benchmark.sh' ! -name 'Makefile' ! -name '*.bpf.c' -exec rm -f {} +
