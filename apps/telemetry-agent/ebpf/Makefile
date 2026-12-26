# Compilation CO-RE du programme eBPF Aegis Kernel Guard (Linux x86_64 / arm64)
# Prérequis sur hôte Linux bare-metal / VM privilégiée : clang, llvm, libbpf-dev, linux-headers

CLANG ?= clang
TARGET_ARCH ?= x86
OUTPUT ?= aegis_kernel_guard.bpf.o

all: $(OUTPUT)

$(OUTPUT): aegis_kernel_guard.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(TARGET_ARCH) -c $< -o $@

clean:
	rm -f $(OUTPUT)
