#include <pongo.h>
#include <stdint.h>
#include <stddef.h>

/*
 * a10_probe.c - PongoOS EL1 bare-metal CPU/MMU probe & live-emulation PoC
 *
 * Registers shell commands in PongoOS:
 *   a10_id   - Dump raw MIDR/CTR and ID_AA64* ISA/MMU registers at EL1
 *   a10_isa  - Execute each ARMv8.0-v8.5 instruction group under a guarded VBAR_EL1 trap
 *   a10_emu  - Demonstrate live EL1 trap-and-emulate of ARMv8.1 LDADDAL on A10
 */

static volatile uint64_t g_trap_count = 0;
static volatile uint64_t g_last_esr = 0;
static volatile uint64_t g_last_far = 0;
static volatile uint64_t g_emu_enabled = 0;
static volatile uint64_t g_emu_count = 0;

typedef struct {
    uint64_t x[31];
    uint64_t sp;
    uint64_t elr;
    uint64_t spsr;
} trap_frame_t;

/*
 * Emulates a subset of ARMv8.1 LSE atomic instructions inside EL1 sync handler:
 * Currently supports 64-bit LDADDAL X_s, X_t, [X_n] (size=11, A=1, R=1, opc=000):
 *   Encoding: 11 111000 1 1 Rs 0 000 00 Rn Rt
 *   Mask:     0xFFE0FC00, Value: 0xF8E00000 (LDADDAL Xs, Xt, [Xn])
 */
static int try_emulate_instruction(trap_frame_t *tf, uint32_t insn) {
    if ((insn & 0xFFE0FC00u) == 0xF8E00000u) {
        uint32_t rs = (insn >> 16) & 0x1Fu;
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rt = insn & 0x1Fu;

        uint64_t addr = (rn == 31) ? tf->sp : tf->x[rn];
        uint64_t add_val = (rs == 31) ? 0 : tf->x[rs];

        /* Emulate atomically using ARMv8.0 LDAXR / STLXR loop */
        uint64_t old_val = 0;
        uint32_t status = 0;
        __asm__ volatile(
            "1: ldaxr %0, [%2]\n"
            "   add   %1, %0, %3\n"
            "   stlxr %w1, %1, [%2]\n"
            "   cbnz  %w1, 1b\n"
            : "=&r"(old_val), "=&r"(status)
            : "r"(addr), "r"(add_val)
            : "memory"
        );

        if (rt != 31) {
            tf->x[rt] = old_val;
        }
        g_emu_count++;
        return 1;
    }
    return 0;
}

void a10_sync_handler_c(trap_frame_t *tf, uint64_t esr, uint64_t far) {
    g_trap_count++;
    g_last_esr = esr;
    g_last_far = far;

    uint32_t ec = (uint32_t)((esr >> 26) & 0x3Fu);
    /* EC = 0x00 (Unknown reason / undef insn), 0x07 (SIMD/FP), 0x18 (MSR/MRS trap) */
    if (g_emu_enabled && ec == 0x00) {
        uint32_t insn = *(volatile uint32_t *)(uintptr_t)tf->elr;
        if (try_emulate_instruction(tf, insn)) {
            tf->elr += 4;
            return;
        }
    }

    /* Skip faulting 4-byte instruction so the probe keeps running */
    tf->elr += 4;
}

/*
 * 2 KB aligned ARMv8 exception vector table for safe probing in EL1.
 * Calls a10_sync_handler_c on Current EL Sync (SP0 and SPx).
 */
__asm__(
    ".text\n"
    ".balign 2048\n"
    ".global _a10_probe_vbar\n"
    "_a10_probe_vbar:\n"
    /* 0x000: Current EL with SP0, Synchronous */
    "b _a10_sync_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n" /* IRQ */
    ".balign 128\n"
    "b _a10_unhandled_stub\n" /* FIQ */
    ".balign 128\n"
    "b _a10_unhandled_stub\n" /* SError */

    /* 0x200: Current EL with SPx, Synchronous */
    ".balign 128\n"
    "b _a10_sync_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"

    /* 0x400: Lower EL AArch64 */
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"

    /* 0x600: Lower EL AArch32 */
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"
    ".balign 128\n"
    "b _a10_unhandled_stub\n"

    "_a10_sync_stub:\n"
    "sub sp, sp, #272\n"
    "stp x0,  x1,  [sp, #0]\n"
    "stp x2,  x3,  [sp, #16]\n"
    "stp x4,  x5,  [sp, #32]\n"
    "stp x6,  x7,  [sp, #48]\n"
    "stp x8,  x9,  [sp, #64]\n"
    "stp x10, x11, [sp, #80]\n"
    "stp x12, x13, [sp, #96]\n"
    "stp x14, x15, [sp, #112]\n"
    "stp x16, x17, [sp, #128]\n"
    "stp x18, x19, [sp, #144]\n"
    "stp x20, x21, [sp, #160]\n"
    "stp x22, x23, [sp, #176]\n"
    "stp x24, x25, [sp, #192]\n"
    "stp x26, x27, [sp, #208]\n"
    "stp x28, x29, [sp, #224]\n"
    "add x0, sp, #272\n"
    "stp x30, x0,  [sp, #240]\n"
    "mrs x1, elr_el1\n"
    "mrs x2, spsr_el1\n"
    "stp x1,  x2,  [sp, #256]\n"

    "mov x0, sp\n"
    "mrs x1, esr_el1\n"
    "mrs x2, far_el1\n"
    "bl _a10_sync_handler_c\n"

    "ldp x1,  x2,  [sp, #256]\n"
    "msr elr_el1, x1\n"
    "msr spsr_el1, x2\n"
    "ldp x30, x0,  [sp, #240]\n"
    "ldp x28, x29, [sp, #224]\n"
    "ldp x26, x27, [sp, #208]\n"
    "ldp x24, x25, [sp, #192]\n"
    "ldp x22, x23, [sp, #176]\n"
    "ldp x20, x21, [sp, #160]\n"
    "ldp x18, x19, [sp, #144]\n"
    "ldp x16, x17, [sp, #128]\n"
    "ldp x14, x15, [sp, #112]\n"
    "ldp x12, x13, [sp, #96]\n"
    "ldp x10, x11, [sp, #80]\n"
    "ldp x8,  x9,  [sp, #64]\n"
    "ldp x6,  x7,  [sp, #48]\n"
    "ldp x4,  x5,  [sp, #32]\n"
    "ldp x2,  x3,  [sp, #16]\n"
    "ldp x0,  x1,  [sp, #0]\n"
    "add sp, sp, #272\n"
    "eret\n"

    "_a10_unhandled_stub:\n"
    "eret\n"
);

extern uint8_t a10_probe_vbar[];

static uint64_t begin_guarded_el1(uint64_t *saved_daif) {
    uint64_t old_vbar = 0;
    uint64_t daif = 0;
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    *saved_daif = daif;
    __asm__ volatile("msr daifset, #0xf" ::: "memory");
    __asm__ volatile("mrs %0, vbar_el1" : "=r"(old_vbar));
    __asm__ volatile("msr vbar_el1, %0\nisb\n" :: "r"(a10_probe_vbar) : "memory");
    g_trap_count = 0;
    g_last_esr = 0;
    return old_vbar;
}

static void end_guarded_el1(uint64_t old_vbar, uint64_t saved_daif) {
    __asm__ volatile("msr vbar_el1, %0\nisb\n" :: "r"(old_vbar) : "memory");
    __asm__ volatile("msr daif, %0\nisb\n" :: "r"(saved_daif) : "memory");
}

static uint32_t nibble(uint64_t v, int shift) {
    return (uint32_t)((v >> shift) & 0xFu);
}

static void cmd_a10_id(const char *cmd, char *args) {
    (void)cmd; (void)args;
    uint64_t midr = 0, ctr = 0, pfr0 = 0, isar0 = 0, isar1 = 0, mmfr0 = 0, mmfr1 = 0, sctlr = 0, cpacr = 0;

    __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    __asm__ volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
    __asm__ volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr0));
    __asm__ volatile("mrs %0, id_aa64mmfr1_el1" : "=r"(mmfr1));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    __asm__ volatile("mrs %0, cpacr_el1" : "=r"(cpacr));

    iprintf("=== Apple A10 EL1 Silicon Feature Dump ===\n");
    iprintf("MIDR_EL1         : 0x%016llx (Implementer=0x%02x Part=0x%03x)\n",
            (unsigned long long)midr, (unsigned)((midr >> 24) & 0xff), (unsigned)((midr >> 4) & 0xfff));
    iprintf("CTR_EL0          : 0x%016llx\n", (unsigned long long)ctr);
    iprintf("SCTLR_EL1        : 0x%016llx  CPACR_EL1: 0x%016llx (FPEN=%u)\n",
            (unsigned long long)sctlr, (unsigned long long)cpacr, (unsigned)((cpacr >> 20) & 3));
    iprintf("ID_AA64PFR0_EL1  : 0x%016llx\n", (unsigned long long)pfr0);
    iprintf("  EL0=%u (1=64-only, 2=64+32bit)  EL2=%u  EL3=%u  FP=%u  ASIMD=%u  SVE=%u\n",
            nibble(pfr0, 0), nibble(pfr0, 8), nibble(pfr0, 12),
            nibble(pfr0, 16), nibble(pfr0, 20), nibble(pfr0, 32));

    iprintf("ID_AA64ISAR0_EL1 : 0x%016llx\n", (unsigned long long)isar0);
    iprintf("  AES=%u SHA1=%u SHA2=%u CRC32=%u LSE(Atomics)=%u RDM=%u SHA3=%u SM3=%u SM4=%u DP=%u\n",
            nibble(isar0, 4), nibble(isar0, 8), nibble(isar0, 12), nibble(isar0, 16),
            nibble(isar0, 20), nibble(isar0, 28), nibble(isar0, 32), nibble(isar0, 36),
            nibble(isar0, 40), nibble(isar0, 44));

    iprintf("ID_AA64ISAR1_EL1 : 0x%016llx\n", (unsigned long long)isar1);
    iprintf("  DPB=%u APA(PAC)=%u API(PAC)=%u JSCVT=%u FCMA=%u LRCPC=%u GPA=%u GPI=%u FRINTTS=%u\n",
            nibble(isar1, 0), nibble(isar1, 4), nibble(isar1, 8), nibble(isar1, 12),
            nibble(isar1, 16), nibble(isar1, 20), nibble(isar1, 24), nibble(isar1, 28),
            nibble(isar1, 32));

    iprintf("ID_AA64MMFR0_EL1 : 0x%016llx\n", (unsigned long long)mmfr0);
    iprintf("  TGran4=%u (0=yes, 0xf=NO!)  TGran64=%u (0=yes, 0xf=NO!)  TGran16=%u (1=yes!)\n",
            nibble(mmfr0, 28), nibble(mmfr0, 24), nibble(mmfr0, 20));
    iprintf("ID_AA64MMFR1_EL1 : 0x%016llx\n", (unsigned long long)mmfr1);
}

typedef void (*probe_fn_t)(void);

static void probe_aes(void) {
    __asm__ volatile(".inst 0x4e284800\n"); /* aese v0.16b, v0.16b */
}
static void probe_sha256(void) {
    __asm__ volatile(".inst 0x5e004000\n"); /* sha256h q0, q0, v0.4s */
}
static void probe_crc32(void) {
    __asm__ volatile(".inst 0x1ac04000\n"); /* crc32b w0, w0, w0 */
}
static void probe_lse_ldadd(void) {
    volatile uint64_t dummy = 0;
    register uint64_t r_val __asm__("x0") = 1;
    register uint64_t r_res __asm__("x1") = 0;
    register volatile uint64_t *r_ptr __asm__("x2") = &dummy;
    __asm__ volatile(
        ".inst 0xf8e00041\n" /* ldaddal x0, x1, [x2] */
        : "+r"(r_res)
        : "r"(r_val), "r"(r_ptr)
        : "memory"
    );
}
static void probe_lse_cas(void) {
    volatile uint64_t dummy = 0;
    register uint64_t r_cmp __asm__("x0") = 0;
    register uint64_t r_new __asm__("x1") = 1;
    register volatile uint64_t *r_ptr __asm__("x2") = &dummy;
    __asm__ volatile(
        ".inst 0xc8e0fc41\n" /* casal x0, x1, [x2] */
        : "+r"(r_cmp)
        : "r"(r_new), "r"(r_ptr)
        : "memory"
    );
}
static void probe_rdm(void) {
    __asm__ volatile(".inst 0x2e808400\n"); /* sqrdmlah v0.4s, v0.4s, v0.4s */
}
static void probe_dotprod(void) {
    __asm__ volatile(".inst 0x4e809400\n"); /* sdot v0.4s, v0.16b, v0.16b */
}
static void probe_fp16(void) {
    __asm__ volatile(".inst 0x1ee02000\n"); /* fadd h0, h0, h0 */
}
static void probe_pauth(void) {
    __asm__ volatile(".inst 0xdac10000\n"); /* pacia x0, x0 */
}
static void probe_bti(void) {
    /* HINT #34 (BTI c) never traps on ARMv8.0 because HINTs are NOPs; report via ID reg */
    __asm__ volatile("hint #34\n");
}
static void probe_sve(void) {
    __asm__ volatile(".inst 0x04000400\n"); /* add z0.b, z0.b, #0 */
}

static void run_probe(const char *name, const char *isa_req, probe_fn_t fn) {
    uint64_t daif = 0;
    uint64_t old_vbar = begin_guarded_el1(&daif);
    g_emu_enabled = 0;
    fn();
    uint64_t traps = g_trap_count;
    uint64_t esr = g_last_esr;
    end_guarded_el1(old_vbar, daif);

    if (traps == 0) {
        iprintf("  [PASS] %-18s (%s)\n", name, isa_req);
    } else {
        iprintf("  [TRAP] %-18s (%s) -> traps=%llu ESR=0x%08llx (EC=0x%02x)\n",
                name, isa_req, (unsigned long long)traps, (unsigned long long)esr,
                (unsigned)((esr >> 26) & 0x3f));
    }
}

static void cmd_a10_isa(const char *cmd, char *args) {
    (void)cmd; (void)args;
    iprintf("=== Apple A10 Live Silicon Instruction Matrix ===\n");
    run_probe("AES (AESE)",       "ARMv8.0-Crypto", probe_aes);
    run_probe("SHA256 (SHA256H)", "ARMv8.0-Crypto", probe_sha256);
    run_probe("CRC32 (CRC32B)",   "ARMv8.0-CRC32",  probe_crc32);
    run_probe("LSE (LDADDAL)",    "ARMv8.1-LSE",    probe_lse_ldadd);
    run_probe("LSE (CASAL)",      "ARMv8.1-LSE",    probe_lse_cas);
    run_probe("RDM (SQRDMLAH)",   "ARMv8.1-RDMA",   probe_rdm);
    run_probe("FP16 (FADD H0)",   "ARMv8.2-FP16",   probe_fp16);
    run_probe("DotProd (SDOT)",   "ARMv8.2-DotProd",probe_dotprod);
    run_probe("PAuth (PACIA)",    "ARMv8.3-PAuth",  probe_pauth);
    run_probe("BTI (HINT #34)",   "ARMv8.5-BTI (NOP on v8.0)", probe_bti);
    run_probe("SVE (ADD Z0.B)",   "ARMv8.2-SVE",    probe_sve);
}

static void cmd_a10_emu(const char *cmd, char *args) {
    (void)cmd; (void)args;
    volatile uint64_t counter = 40;
    uint64_t daif = 0;
    uint64_t old_vbar = begin_guarded_el1(&daif);
    g_emu_enabled = 1;
    g_emu_count = 0;

    register uint64_t r_add __asm__("x0") = 2;
    register uint64_t r_old __asm__("x1") = 0;
    register volatile uint64_t *r_ptr __asm__("x2") = &counter;
    __asm__ volatile(
        ".inst 0xf8e00041\n" /* ldaddal x0, x1, [x2] */
        : "+r"(r_old)
        : "r"(r_add), "r"(r_ptr)
        : "memory"
    );

    uint64_t traps = g_trap_count;
    uint64_t emus = g_emu_count;
    g_emu_enabled = 0;
    end_guarded_el1(old_vbar, daif);

    iprintf("=== Live EL1 Trap-and-Emulate Demo (LDADDAL 40 + 2) ===\n");
    iprintf("  traps=%llu emulated=%llu old_val=%llu new_val=%llu\n",
            (unsigned long long)traps,
            (unsigned long long)emus,
            (unsigned long long)r_old,
            (unsigned long long)counter);
}

void module_entry(void) {
    iprintf("[a10_probe] Loaded! Commands: a10_id, a10_isa, a10_emu\n");
    command_register("a10_id",  "Dump Apple A10 CPU/MMU ID registers at EL1", cmd_a10_id);
    command_register("a10_isa", "Test ARMv8.0-v8.5 instructions directly on A10", cmd_a10_isa);
    command_register("a10_emu", "Demo live EL1 trap-and-emulate for ARMv8.1 LDADDAL", cmd_a10_emu);
}
