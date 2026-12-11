# Makefile for a10_probe PongoOS module (builds on macOS GitHub Actions or Linux with ld64)
#
# Point PONGO_DIR to your cloned checkra1n/PongoOS repository, e.g.:
#   make PONGO_DIR=~/PongoOS

PONGO_DIR ?= ../../PongoOS
UNAME_S   := $(shell uname -s)

# Auto-discover where pongo.h and sys/cdefs.h live inside PONGO_DIR across PongoOS versions
PONGO_H_DIR := $(shell find $(PONGO_DIR) -maxdepth 4 -name "pongo.h" -exec dirname {} \; 2>/dev/null | head -n 1)
CDEFS_INC_DIR := $(shell find $(PONGO_DIR) -maxdepth 6 -path "*/sys/cdefs.h" 2>/dev/null | head -n 1 | xargs -r dirname | xargs -r dirname)

ifeq ($(origin CC),default)
  ifeq ($(UNAME_S),Darwin)
    CC := xcrun -sdk iphoneos clang
  else
    CC := clang
  endif
endif

ifeq ($(origin LD),default)
  ifeq ($(UNAME_S),Darwin)
    LD := xcrun -sdk iphoneos ld
  else
    LD := ld64
  endif
endif

INC_FLAGS := -I$(PONGO_DIR)/include -I$(PONGO_DIR)/src -I$(PONGO_DIR)/src/kernel \
             -I$(PONGO_DIR)/src/shell -I$(PONGO_DIR)/src/drivers -I$(PONGO_DIR)/apple-include -Ishim \
             -I$(PONGO_DIR)/newlib/newlib/libc/include -I$(PONGO_DIR)/aarch64-none-darwin/include
ifneq ($(CDEFS_INC_DIR),)
  INC_FLAGS := -I$(CDEFS_INC_DIR) $(INC_FLAGS)
endif
ifneq ($(PONGO_H_DIR),)
  INC_FLAGS := -I$(PONGO_H_DIR) $(INC_FLAGS)
endif

CFLAGS  := -target arm64-apple-ios14.0 -O2 -Wall -Wextra \
           -ffreestanding -fno-stack-protector -fno-builtin \
           -mgeneral-regs-only $(INC_FLAGS)

LDFLAGS := -arch arm64 -kext -undefined dynamic_lookup -e _module_entry

TARGET  := a10_probe.module

all: $(TARGET)

a10_probe.o: a10_probe.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): a10_probe.o
	$(LD) $(LDFLAGS) -o $@ $^

clean:
	rm -f *.o $(TARGET)
