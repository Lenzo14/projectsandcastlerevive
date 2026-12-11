#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/auxv.h>
#include <unistd.h>

/*
 * live_emu_poc.c - AArch64 Linux/Android EL0 ISA Probe & Live SIGILL Translator
 *
 * Build modes:
 *   1) Standalone test binary (for Sandcastle Linux/Android or qemu-aarch64):
 *      aarch64-linux-gnu-gcc -static -O2 live_emu_poc.c -o live_emu_poc
 *
 *   2) LD_PRELOAD live translator library for Android/Linux binaries:
 *      aarch64-linux-gnu-gcc -shared -fPIC -O2 -DLD_PRELOAD_SHIM live_emu_poc.c -o liblse_emu.so
 */

static volatile sig_atomic_t g_emu_active = 0;
static volatile uint64_t g_sigill_count = 0;
static volatile uint64_t g_emulated_lse_count = 0;

static inline uint64_t get_reg(const ucontext_t *uc, uint32_t reg, int is_base) {
    if (reg == 31) {
        return is_base ? (uint64_t)uc->uc_mcontext.sp : 0;
    }
    return (uint64_t)uc->uc_mcontext.regs[reg];
}

static inline void set_reg(ucontext_t *uc, uint32_t reg, uint64_t val) {
    if (reg < 31) {
        uc->uc_mcontext.regs[reg] = val;
    }
}

/*
 * Emulates 32-bit and 64-bit ARMv8.1 LSE atomics:
 *  - LDADD / LDADDA / LDADDL / LDADDAL (32 & 64 bit)
 *  - SWP   / SWPA   / SWPL   / SWPAL   (32 & 64 bit)
 *  - CAS   / CASA   / CASL   / CASAL   (32 & 64 bit)
 *
 * Returns 1 if emulated, 0 if unknown.
 */
static int emulate_lse_insn(ucontext_t *uc, uint32_t insn) {
    /*
     * LDADD* / SWP*:
     *   [31:30] size: 10 = 32-bit, 11 = 64-bit
     *   [29:24] = 111000
     *   [23:22] = A, R
     *   [21]    = 1
     *   [20:16] = Rs
     *   [15]    = 0
     *   [14:12] = opc (000=LDADD, 100=SWP? wait: SWP has [15:10]=100000 -> bit 15=1!)
     *   [11:10] = 00
     *   [9:5]   = Rn
     *   [4:0]   = Rt
     */
    uint32_t size = (insn >> 30) & 0x3u;
    if ((insn & 0x3F200C00u) == 0x38200000u && (size == 2 || size == 3)) {
        uint32_t rs  = (insn >> 16) & 0x1Fu;
        uint32_t bit15 = (insn >> 15) & 0x1u;
        uint32_t opc = (insn >> 12) & 0x7u;
        uint32_t rn  = (insn >> 5) & 0x1Fu;
        uint32_t rt  = insn & 0x1Fu;

        uint64_t addr = get_reg(uc, rn, 1);
        uint64_t operand = get_reg(uc, rs, 0);

        /* LDADD* (bit15 == 0, opc == 000) or SWP* (bit15 == 1, opc == 000) */
        if (opc == 0 && (bit15 == 0 || bit15 == 1)) {
            if (size == 3) {
                uint64_t oldv = 0, tmp = 0;
                uint32_t st = 0;
                if (bit15 == 0) {
                    __asm__ volatile(
                        "1: ldaxr %0, [%3]\n"
                        "   add   %1, %0, %4\n"
                        "   stlxr %w2, %1, [%3]\n"
                        "   cbnz  %w2, 1b\n"
                        : "=&r"(oldv), "=&r"(tmp), "=&r"(st)
                        : "r"(addr), "r"(operand)
                        : "memory"
                    );
                } else {
                    __asm__ volatile(
                        "1: ldaxr %0, [%2]\n"
                        "   stlxr %w1, %3, [%2]\n"
                        "   cbnz  %w1, 1b\n"
                        : "=&r"(oldv), "=&r"(st)
                        : "r"(addr), "r"(operand)
                        : "memory"
                    );
                }
                set_reg(uc, rt, oldv);
            } else {
                uint32_t oldv = 0, tmp = 0, st = 0;
                uint32_t op32 = (uint32_t)operand;
                if (bit15 == 0) {
                    __asm__ volatile(
                        "1: ldaxr %w0, [%3]\n"
                        "   add   %w1, %w0, %w4\n"
                        "   stlxr %w2, %w1, [%3]\n"
                        "   cbnz  %w2, 1b\n"
                        : "=&r"(oldv), "=&r"(tmp), "=&r"(st)
                        : "r"(addr), "r"(op32)
                        : "memory"
                    );
                } else {
                    __asm__ volatile(
                        "1: ldaxr %w0, [%2]\n"
                        "   stlxr %w1, %w3, [%2]\n"
                        "   cbnz  %w1, 1b\n"
                        : "=&r"(oldv), "=&r"(st)
                        : "r"(addr), "r"(op32)
                        : "memory"
                    );
                }
                set_reg(uc, rt, (uint64_t)oldv);
            }
            g_emulated_lse_count++;
            return 1;
        }
    }

    /*
     * CAS* (32-bit and 64-bit):
     *   [31:30] size: 10 = 32-bit, 11 = 64-bit
     *   [29:23] = 0010001
     *   [22]    = L (acquire)
     *   [21]    = 1
     *   [20:16] = Rs (expected)
     *   [15]    = o0 (release)
     *   [14:10] = 11111
     *   [9:5]   = Rn
     *   [4:0]   = Rt (new value)
     */
    if ((insn & 0x3FA07C00u) == 0x08A07C00u && (size == 2 || size == 3)) {
        uint32_t rs = (insn >> 16) & 0x1Fu;
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rt = insn & 0x1Fu;

        uint64_t addr = get_reg(uc, rn, 1);
        uint64_t expected = get_reg(uc, rs, 0);
        uint64_t desired  = get_reg(uc, rt, 0);

        if (size == 3) {
            uint64_t cur = 0;
            uint32_t st = 0;
            __asm__ volatile(
                "1: ldaxr %0, [%2]\n"
                "   cmp   %0, %3\n"
                "   b.ne  2f\n"
                "   stlxr %w1, %4, [%2]\n"
                "   cbnz  %w1, 1b\n"
                "2:\n"
                : "=&r"(cur), "=&r"(st)
                : "r"(addr), "r"(expected), "r"(desired)
                : "cc", "memory"
            );
            set_reg(uc, rs, cur);
        } else {
            uint32_t cur = 0, st = 0;
            uint32_t exp32 = (uint32_t)expected;
            uint32_t des32 = (uint32_t)desired;
            __asm__ volatile(
                "1: ldaxr %w0, [%2]\n"
                "   cmp   %w0, %w3\n"
                "   b.ne  2f\n"
                "   stlxr %w1, %w4, [%2]\n"
                "   cbnz  %w1, 1b\n"
                "2:\n"
                : "=&r"(cur), "=&r"(st)
                : "r"(addr), "r"(exp32), "r"(des32)
                : "cc", "memory"
            );
            set_reg(uc, rs, (uint64_t)cur);
        }
        g_emulated_lse_count++;
        return 1;
    }

    return 0;
}

static void sigill_handler(int sig, siginfo_t *si, void *ucontext_raw) {
    (void)sig;
    (void)si;
    ucontext_t *uc = (ucontext_t *)ucontext_raw;
    g_sigill_count++;

    uint32_t insn = *(volatile uint32_t *)(uintptr_t)uc->uc_mcontext.pc;
    if (g_emu_active && emulate_lse_insn(uc, insn)) {
        uc->uc_mcontext.pc += 4;
        return;
    }

#ifdef LD_PRELOAD_SHIM
    /* In LD_PRELOAD mode, restore default handler and re-raise if unhandled */
    signal(SIGILL, SIG_DFL);
    return;
#else
    /* In probe mode, skip the faulting 4-byte instruction */
    uc->uc_mcontext.pc += 4;
#endif
}

static void install_sigill_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigill_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, NULL);
}

#ifdef LD_PRELOAD_SHIM
__attribute__((constructor))
static void init_ld_preload_emu(void) {
    g_emu_active = 1;
    install_sigill_handler();
}
#else

static void print_hwcaps(void) {
    unsigned long pagesz = getauxval(AT_PAGESZ);
    unsigned long hwcap  = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);

    printf("=== Linux EL0 Environment ===\n");
    printf("Page Size : %lu bytes%s\n", pagesz,
           (pagesz == 16384) ? " (16 KB - Apple Silicon / Sandcastle!)" : "");
    printf("AT_HWCAP  : 0x%016lx\n", hwcap);
    printf("AT_HWCAP2 : 0x%016lx\n", hwcap2);

    struct { unsigned bit; const char *name; } caps[] = {
        { 0, "FP" }, { 1, "ASIMD" }, { 3, "AES" }, { 4, "PMULL" },
        { 5, "SHA1" }, { 6, "SHA2" }, { 7, "CRC32" }, { 8, "ATOMICS (LSE)" },
        { 9, "FPHP" }, { 10, "ASIMDHP" }, { 12, "ASIMDRDM" }, { 20, "ASIMDDP (DotProd)" },
        { 22, "SVE" }, { 30, "PACA" }
    };
    printf("Decoded   :");
    for (size_t i = 0; i < sizeof(caps)/sizeof(caps[0]); i++) {
        if (hwcap & (1UL << caps[i].bit)) {
            printf(" %s", caps[i].name);
        }
    }
    printf("\n\n");
}

typedef void (*probe_fn_t)(void);
static void test_aes(void)     { __asm__ volatile(".inst 0x4e284800\n"); }
static void test_sha256(void)  { __asm__ volatile(".inst 0x5e004000\n"); }
static void test_crc32(void)   { __asm__ volatile(".inst 0x1ac04000\n"); }
static void test_rdm(void)     { __asm__ volatile(".inst 0x2e808400\n"); }
static void test_fp16(void)    { __asm__ volatile(".inst 0x1ee02000\n"); }
static void test_dotprod(void) { __asm__ volatile(".inst 0x4e809400\n"); }
static void test_pauth(void)   { __asm__ volatile(".inst 0xdac10000\n"); }
static void test_sve(void)     { __asm__ volatile(".inst 0x04000400\n"); }

static void test_ldadd(void) {
    volatile uint64_t v = 10;
    register uint64_t a __asm__("x0") = 5;
    register uint64_t out __asm__("x1") = 0;
    register volatile uint64_t *p __asm__("x2") = &v;
    __asm__ volatile(".inst 0xf8e00041\n" : "+r"(out) : "r"(a), "r"(p) : "memory");
}

static void run_test(const char *label, probe_fn_t fn) {
    g_sigill_count = 0;
    g_emu_active = 0;
    fn();
    printf("  [%s] %s\n", g_sigill_count ? "SIGILL" : "NATIVE", label);
}

int main(void) {
    print_hwcaps();
    install_sigill_handler();

    printf("=== Raw Instruction Support Probe ===\n");
    run_test("AES (ARMv8.0-Crypto)",    test_aes);
    run_test("SHA256 (ARMv8.0-Crypto)", test_sha256);
    run_test("CRC32 (ARMv8.0-CRC32)",   test_crc32);
    run_test("LDADDAL (ARMv8.1-LSE)",   test_ldadd);
    run_test("SQRDMLAH (ARMv8.1-RDM)",  test_rdm);
    run_test("FADD H0 (ARMv8.2-FP16)",  test_fp16);
    run_test("SDOT (ARMv8.2-DotProd)",  test_dotprod);
    run_test("PACIA (ARMv8.3-PAuth)",   test_pauth);
    run_test("ADD Z0 (ARMv8.2-SVE)",    test_sve);

    printf("\n=== Live SIGILL Translator Demo (LSE -> ARMv8.0 LDAXR/STLXR) ===\n");
    g_emu_active = 1;
    g_sigill_count = 0;
    g_emulated_lse_count = 0;

    volatile uint64_t val = 100;
    register uint64_t addv __asm__("x0") = 23;
    register uint64_t oldv __asm__("x1") = 0;
    register volatile uint64_t *ptr __asm__("x2") = &val;
    __asm__ volatile(".inst 0xf8e00041\n" : "+r"(oldv) : "r"(addv), "r"(ptr) : "memory");

    register uint64_t exp __asm__("x0") = 123;
    register uint64_t des __asm__("x1") = 999;
    __asm__ volatile(".inst 0xc8e0fc41\n" : "+r"(exp) : "r"(des), "r"(ptr) : "memory");

    printf("  SIGILL traps=%llu, emulated LSE=%llu, final val=%llu (expected 999)\n",
           (unsigned long long)g_sigill_count,
           (unsigned long long)g_emulated_lse_count,
           (unsigned long long)val);
    return 0;
}
#endif
