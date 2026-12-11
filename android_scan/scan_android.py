#!/usr/bin/env python3
"""
scan_android.py - Offline Android APK / ELF Compatibility Scanner for Apple A10 (Project Sandcastle)

Scans .apk archives, .so shared libraries, ELF executables, or whole Android directories
and reports:
  1. ABI compatibility (32-bit armeabi-v7a vs 64-bit arm64-v8a)
  2. 4 KB vs 16 KB ELF PT_LOAD page-alignment incompatibilities
  3. ARMv8.1+ instructions that trap or are unsupported on Apple A10 (ARMv8.0-A):
     - ARMv8.1 LSE Atomics (LDADD/SWP/CAS/LDCLR/LDSET/...)
     - ARMv8.2 SVE
     - ARMv8.2 DotProd (SDOT / UDOT)
     - ARMv8.3 non-HINT Pointer Authentication (PACIA/AUTIA/etc.)
     - Safe HINT-space PAuth/BTI (NOPs on A10, reported separately)
  4. Graphics library dependencies (libEGL / libGLESv2 / libGLESv3 / libvulkan)
"""

import argparse
import os
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
EM_ARM = 40
EM_AARCH64 = 183
PT_LOAD = 1
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1
PF_W = 0x2
SHT_PROGBITS = 1
SHF_EXECINSTR = 0x4
DT_NEEDED = 1


def classify_a64_insn(insn: int) -> str | None:
    """Return a category string if the A64 opcode uses ARMv8.1+ / optional features."""
    # ARMv8.2 SVE: bits [28:25] == 0010
    if (insn & 0x1E000000) == 0x04000000:
        return "SVE (v8.2+)"

    # ARMv8.1 LSE Atomics (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP)
    # [29:24]=111000, [21]=1, [11:10]=00, size in [31:30]
    if (insn & 0x3F200C00) == 0x38200000:
        return "LSE-Atomic (v8.1)"

    # ARMv8.1 LSE CAS (32/64-bit): [29:23]=0010001, [21]=1, [14:10]=11111
    if (insn & 0x3FA07C00) == 0x08A07C00:
        return "LSE-CAS (v8.1)"

    # ARMv8.1 LSE CASP (pair): [29:23]=0010000, [21]=1, [14:10]=11111, [31]=0
    if (insn & 0xBFA07C00) == 0x08207C00:
        return "LSE-CASP (v8.1)"

    # ARMv8.2 DotProd (SDOT / UDOT vector): [31]=0, [29:22]=00111010, [15:10]=100101
    if (insn & 0x9FC0FC00) == 0x0E809400:
        return "DotProd (v8.2)"

    # ARMv8.1 RDMA (SQRDMLAH / SQRDMLSH vector): [31]=0, [29:24]=101110, [15:10]=100001 or 100011
    if (insn & 0x9F00F400) == 0x0E008400 and ((insn >> 22) & 0x3) != 0x3:
        # Distinguish vector SQRDMLAH/SQRDMLSH (bit 21=0, [15:11]=10000)
        if (insn & 0xBF20F400) == 0x2E008400:
            return "RDMA (v8.1)"

    # ARMv8.3 non-HINT Pointer Authentication (Data processing 1-source PAuth):
    # [31:21]=11011010110, [20:16]=00001, [15:13]=000 -> PACIA/PACIB/AUTIA/AUTIB/etc.
    if (insn & 0xFFFFE000) == 0xDAC10000:
        return "PAuth-NonHint (v8.3)"

    # Safe HINT-space PAuth / BTI (execute as NOP on A10 ARMv8.0)
    # HINT encoding: [31:12] == 0xD5032
    if (insn & 0xFFFFF01F) == 0xD503201F:
        crm_op2 = (insn >> 5) & 0x7F
        # PACIASP/PACIBSP/AUTIASP/AUTIBSP/BTI live in CRm=1..4
        if 0x08 <= crm_op2 <= 0x27:
            return "HINT-PAC/BTI (NOP on A10)"

    return None


def parse_elf(data: bytes, name: str) -> dict:
    res = {
        "name": name,
        "valid_elf": False,
        "arch": "unknown",
        "page_16k_ok": True,
        "min_p_align": None,
        "page_overlap_warnings": 0,
        "relro_present": False,
        "relro_16k_ok": True,
        "needed_gpu": [],
        "insn_counts": Counter(),
        "total_insns": 0,
    }

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return res

    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:  # little-endian only
        return res

    res["valid_elf"] = True

    if ei_class == 1:
        # 32-bit ELF
        e_machine = struct.unpack_from("<H", data, 18)[0]
        res["arch"] = "arm32 (armeabi-v7a)" if e_machine == EM_ARM else f"elf32-m{e_machine}"
        return res

    if ei_class != 2:
        return res

    # 64-bit ELF
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_AARCH64:
        res["arch"] = f"elf64-m{e_machine}"
        return res
    res["arch"] = "aarch64 (arm64-v8a)"

    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)

    # Check PT_LOAD alignments, 16 KB page permission overlap, and PT_GNU_RELRO boundaries
    load_segs = []
    min_align = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == PT_LOAD:
            if min_align is None or p_align < min_align:
                min_align = p_align
            load_segs.append((p_vaddr, p_vaddr + p_memsz, p_flags, p_align))
        elif p_type == PT_GNU_RELRO:
            res["relro_present"] = True
            start_aligned = (p_vaddr % 0x4000) == 0
            end_aligned = ((p_vaddr + p_memsz) % 0x4000) == 0
            if not (start_aligned or end_aligned):
                res["relro_16k_ok"] = False

    res["min_p_align"] = min_align
    if min_align is not None and min_align < 0x4000:
        res["page_16k_ok"] = False

    # Check if two PT_LOAD segments with different permissions fall in the same 16 KB page
    for i in range(len(load_segs) - 1):
        s1_end = load_segs[i][1]
        s2_start = load_segs[i + 1][0]
        if (s1_end // 0x4000) == (s2_start // 0x4000) and load_segs[i][2] != load_segs[i + 1][2]:
            res["page_overlap_warnings"] += 1

    # Parse section headers for executable code + dynamic NEEDED entries
    sh_list = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sh_list.append(sh)

    # Check GPU libraries in .dynamic / .dynstr
    dyn_sec = None
    dynstr_sec = None
    for sh in sh_list:
        sh_type = sh[1]
        if sh_type == 6:  # SHT_DYNAMIC
            dyn_sec = sh
            if sh[6] < len(sh_list):  # sh_link -> .dynstr
                dynstr_sec = sh_list[sh[6]]

    if dyn_sec and dynstr_sec:
        d_off, d_size = dyn_sec[4], dyn_sec[5]
        s_off, s_size = dynstr_sec[4], dynstr_sec[5]
        dynstr = data[s_off : s_off + s_size]
        gpu_libs = {"libEGL.so", "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so", "libvulkan.so"}
        for pos in range(d_off, min(d_off + d_size, len(data) - 15), 16):
            d_tag, d_val = struct.unpack_from("<qQ", data, pos)
            if d_tag == 0:
                break
            if d_tag == DT_NEEDED and d_val < len(dynstr):
                end = dynstr.find(b"\x00", d_val)
                lib_name = dynstr[d_val : end if end != -1 else len(dynstr)].decode("utf-8", "replace")
                if lib_name in gpu_libs:
                    res["needed_gpu"].append(lib_name)

    # Scan executable sections instruction-by-instruction
    for sh in sh_list:
        sh_type, sh_flags, _addr, sh_offset, sh_size = sh[1], sh[2], sh[3], sh[4], sh[5]
        if sh_type == SHT_PROGBITS and (sh_flags & SHF_EXECINSTR):
            end = min(sh_offset + sh_size, len(data))
            sec_len = (end - sh_offset) & ~3
            res["total_insns"] += sec_len // 4
            for (insn,) in struct.iter_unpack("<I", data[sh_offset : sh_offset + sec_len]):
                cat = classify_a64_insn(insn)
                if cat:
                    res["insn_counts"][cat] += 1

    return res


def scan_path(target: Path) -> list[dict]:
    results = []
    if target.is_file():
        if target.suffix.lower() == ".apk" or zipfile.is_zipfile(target):
            with zipfile.ZipFile(target, "r") as zf:
                for info in zf.infolist():
                    if info.filename.startswith("lib/") and info.filename.endswith(".so"):
                        results.append(parse_elf(zf.read(info.filename), f"{target.name}!{info.filename}"))
        else:
            results.append(parse_elf(target.read_bytes(), str(target)))
    elif target.is_dir():
        for root, _dirs, files in os.walk(target):
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() == ".apk":
                    results.extend(scan_path(p))
                elif p.suffix.lower() == ".so" or os.access(p, os.X_OK):
                    try:
                        with open(p, "rb") as f:
                            head = f.read(4)
                        if head == ELF_MAGIC:
                            results.append(parse_elf(p.read_bytes(), str(p)))
                    except OSError:
                        pass
    return results


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan Android APKs or ELF binaries for Apple A10 / Project Sandcastle compatibility."
    )
    parser.add_argument("target", help="Path to an .apk, .so, ELF binary, or directory")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: {target} does not exist", file=sys.stderr)
        return 1

    results = [r for r in scan_path(target) if r["valid_elf"]]
    if not results:
        print("No native ELF binaries found.")
        return 0

    arm32_count = 0
    page4k_count = 0
    lse_count = 0
    sve_count = 0

    for r in results:
        print(f"=== {r['name']} ===")
        print(f"  Arch         : {r['arch']}")
        if r["arch"].startswith("arm32"):
            arm32_count += 1
            print("  [BLOCKER]    : 32-bit ARM cannot run on 16 KB ARM64 kernel without DBT/QEMU")
            continue

        if r["min_p_align"] is not None:
            status = "OK (16KB)" if r["page_16k_ok"] else "WARN (4KB p_align)"
            if not r["page_16k_ok"]:
                page4k_count += 1
            relro_msg = "none"
            if r["relro_present"]:
                relro_msg = "OK (16KB boundary)" if r["relro_16k_ok"] else "WARN (not 16KB-aligned)"
            print(
                f"  ELF Align    : 0x{r['min_p_align']:x} [{status}], "
                f"16KB-page-overlaps={r['page_overlap_warnings']}, RELRO={relro_msg}"
            )

        if r["needed_gpu"]:
            print(f"  GPU Libs     : {', '.join(r['needed_gpu'])} (needs SwiftShader/llvmpipe without A10 GPU driver)")

        print(f"  Instructions : {r['total_insns']} scanned")
        if r["insn_counts"]:
            for cat, cnt in r["insn_counts"].most_common():
                print(f"    - {cat}: {cnt}")
                if cat.startswith("LSE"):
                    lse_count += cnt
                if cat.startswith("SVE"):
                    sve_count += cnt
        else:
            print("    - No ARMv8.1+ instructions detected (clean ARMv8.0!)")

    print("\n=== Summary ===")
    print(f"  ELF binaries scanned : {len(results)}")
    print(f"  32-bit ARM binaries  : {arm32_count}")
    print(f"  4KB-aligned ELFs     : {page4k_count}")
    print(f"  Total LSE hits       : {lse_count}")
    print(f"  Total SVE hits       : {sve_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
