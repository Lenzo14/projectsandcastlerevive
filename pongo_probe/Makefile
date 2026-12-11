# Makefile for a10_probe PongoOS module (builds on macOS GitHub Actions or Linux with ld64)
#
# Point PONGO_DIR to your cloned checkra1n/PongoOS repository, e.g.:
#   make PONGO_DIR=~/PongoOS

PONGO_DIR ?= ../../PongoOS
UNAME_S   := $(shell uname -s)

ifeq ($(origin CC),default)
  CC := clang
endif
ifeq ($(origin LD),default)
  ifeq ($(UNAME_S),Darwin)
    LD := ld
  else
    LD := ld64
  endif
endif

CFLAGS  := -target arm64-apple-ios14.0 -O2 -Wall -Wextra \
           -ffreestanding -fno-stack-protector -fno-builtin \
           -mgeneral-regs-only -I$(PONGO_DIR)/include -I$(PONGO_DIR)/src/drivers

LDFLAGS := -arch arm64 -kext -undefined dynamic_lookup -e _module_entry

TARGET  := a10_probe.module

all: $(TARGET)

a10_probe.o: a10_probe.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): a10_probe.o
	$(LD) $(LDFLAGS) -o $@ $^

clean:
	rm -f *.o $(TARGET)
