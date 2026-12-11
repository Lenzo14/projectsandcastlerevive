# Apple A10 (Project Sandcastle) ISA Probe & Live Translation Toolkit

This starter toolkit lets you:
1. **Probe the A10 silicon directly inside `pongoOS` (EL1)** without booting Linux (`pongo_probe/`).
2. **Scan real Android `.apk` / `.so` binaries** to find which ARMv8.1+ instructions, 32-bit ABIs, 4 KB page alignments, and GPU libraries they actually depend on (`android_scan/`).
3. **Test live instruction translation on Linux/Android (EL0)** using a `SIGILL` trap-and-emulate handler (`linux_live_emu/`) that intercepts ARMv8.1 LSE atomics (`LDADDAL`, `SWPAL`, `CASAL`) and emulates them with ARMv8.0 `LDAXR`/`STLXR`.

---

## 0. Build Automatically on GitHub Actions (No Local Toolchain Needed)

This project includes [.github/workflows/build.yml](.github/workflows/build.yml), which automatically:
1. Compiles `live_emu_poc` + `liblse_emu.so` on Ubuntu (`ubuntu-latest`), tests `live_emu_poc` on ARMv8.0 (`qemu-aarch64 -cpu cortex-a53`), and smoke-tests `scan_android.py`.
2. Compiles `pongo_probe/a10_probe.module` on macOS (`macos-latest`) using Apple's native `clang` + `ld` against `checkra1n/PongoOS`.
3. Uploads the compiled binaries as downloadable workflow artifacts (`linux-live-emu-aarch64` and `pongo-a10-probe-module`) under your repo's **Actions** tab.

---

## 1. Accessing from Zorin OS (External SSD)

You can mount your Windows internal SSD in Zorin OS (or copy `sandcastle-a10-probe` to your Zorin home directory):

```bash
cp -r "/media/$USER/<WindowsDrive>/Users/ASUS Zenbook/.gemini/antigravity/scratch/sandcastle-a10-probe" ~/
cd ~/sandcastle-a10-probe
```

Install the build & test tools on Zorin OS:

```bash
sudo apt update
sudo apt install -y clang lld gcc-aarch64-linux-gnu qemu-user python3 git build-essential
```

---

## 2. Scan Normal Android Binaries / APKs First

Run the pure-Python scanner on any `.apk`, `.so`, or pulled Android `/system` directory:

```bash
python3 android_scan/scan_android.py /path/to/app.apk
```

What to watch for:
- **`arm32 (armeabi-v7a)`**: Cannot run natively on a 16 KB-page ARM64 Linux kernel (`CONFIG_COMPAT` is incompatible with 16 KB pages); needs QEMU/DBT.
- **`WARN (4KB p_align)`**: ELF segments aligned to `0x1000` (4 KB) rather than `0x4000` (16 KB); needs relinking (`-Wl,-z,max-page-size=16384`) or a 4 KB-compat loader shim.
- **`LSE-Atomic` / `LSE-CAS`**: ARMv8.1 instructions that trap with `SIGILL` on A10 unless translated live (handled by `liblse_emu.so` below).
- **`GPU Libs`**: `libEGL.so`, `libGLESv2.so`, `libvulkan.so` — require SwiftShader / `llvmpipe` software rendering until an A10 GPU kernel/Mesa driver exists.

---

## 3. Build & Load the `pongoOS` Bare-Metal A10 Module (EL1)

Clone `checkra1n/PongoOS` (or point `PONGO_DIR` at your existing copy):

```bash
git clone https://github.com/checkra1n/PongoOS ~/PongoOS
cd ~/sandcastle-a10-probe/pongo_probe
make PONGO_DIR=~/PongoOS
```

Boot your iPhone 7 into `pongoOS` (via `checkra1n` / `pongoOS` loader), connect with `pongoterm`, and load the module:

```text
pongoOS> modload a10_probe.module
pongoOS> a10_id
pongoOS> a10_isa
pongoOS> a10_emu
```

- `a10_id` dumps raw `ID_AA64PFR0_EL1` (whether 32-bit EL0 is present in silicon), `ID_AA64ISAR0/1_EL1`, and `ID_AA64MMFR0_EL1` (`TGran4` vs `TGran16`).
- `a10_isa` executes ARMv8.0–v8.5 test instructions under a guarded `VBAR_EL1` exception vector and prints `[PASS]` vs `[TRAP]`.
- `a10_emu` enables a live EL1 trap-and-emulate handler and runs an ARMv8.1 `LDADDAL` instruction on A10 hardware.

---

## 4. Build & Test the Linux/Android `SIGILL` Live Translator (EL0)

```bash
cd ~/sandcastle-a10-probe/linux_live_emu
make
```

Test locally on Zorin OS (using `qemu-aarch64` with Cortex-A53 ARMv8.0 CPU emulation so `LDADDAL`/`CASAL` trigger `SIGILL`!):

```bash
qemu-aarch64 -cpu cortex-a53 ./live_emu_poc
```

Or copy `live_emu_poc` / `liblse_emu.so` onto Project Sandcastle Linux/Android:

```bash
# Run the self-test directly on A10:
./live_emu_poc

# Or preload the live LSE translator into any 64-bit Linux/Android binary:
LD_PRELOAD=./liblse_emu.so /path/to/target_binary
```
