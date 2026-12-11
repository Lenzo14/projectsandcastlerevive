ifeq ($(origin CC),default)
  CC := aarch64-linux-gnu-gcc
endif
CFLAGS  := -O2 -Wall -Wextra

all: live_emu_poc liblse_emu.so

live_emu_poc: live_emu_poc.c
	$(CC) $(CFLAGS) -static $< -o $@

liblse_emu.so: live_emu_poc.c
	$(CC) $(CFLAGS) -shared -fPIC -DLD_PRELOAD_SHIM $< -o $@

clean:
	rm -f live_emu_poc liblse_emu.so
