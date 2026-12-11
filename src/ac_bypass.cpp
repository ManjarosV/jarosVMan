#include "ac_bypass.h"

#define NOMINMAX
#include <Windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../kd/include/intel_driver.hpp"
#include "../kd/include/nt.hpp"
#include "../kd/include/utils.hpp"

#pragma comment(lib, "ntdll.lib")

static bool g_loaded = false;

// EPROCESS.Protection offset for Win10 2004+ / Win11 23H2 (build 22631). Adjust if needed.
static constexpr uint64_t kEprocessProtectionOffset = 0x87a;

static uint64_t get_eprocess(uint32_t pid) {
    if (!intel_driver::ntoskrnlAddr) return 0;
    uint64_t PsInitialSystemProcess = intel_driver::GetKernelModuleExport(intel_driver::ntoskrnlAddr, "PsInitialSystemProcess");
    if (!PsInitialSystemProcess) return 0;
    uint64_t system_eproc = 0;
    if (!intel_driver::ReadMemory(PsInitialSystemProcess, &system_eproc, sizeof(system_eproc)) || !system_eproc) return 0;

    uint64_t list_head = system_eproc + 0x448; // ActiveProcessLinks on Win11 23H2 (same as 2004+ usually 0x448)
    // Walk list. UniqueProcessId offset 0x440 on Win11 23H2.
    // These offsets are build-specific; we probe by reading UniqueProcessId.
    // Common offsets: Win10 2004/Win11: UniqueProcessId=0x440, ActiveProcessLinks=0x448
    const uint64_t kPidOffset = 0x440;
    const uint64_t kLinksOffset = 0x448;

    uint64_t cur = system_eproc;
    for (int i = 0; i < 4096; ++i) {
        uint64_t cur_pid = 0;
        if (!intel_driver::ReadMemory(cur + kPidOffset, &cur_pid, sizeof(cur_pid))) break;
        if ((uint32_t)cur_pid == pid) return cur;
        uint64_t flink = 0;
        if (!intel_driver::ReadMemory(cur + kLinksOffset, &flink, sizeof(flink)) || !flink) break;
        uint64_t next = flink - kLinksOffset;
        if (next == system_eproc) break;
        cur = next;
    }
    // fallback: try 0x428/0x430 (older builds)
    const uint64_t kPidOffset2 = 0x428;
    const uint64_t kLinksOffset2 = 0x430;
    cur = system_eproc;
    for (int i = 0; i < 4096; ++i) {
        uint64_t cur_pid = 0;
        if (!intel_driver::ReadMemory(cur + kPidOffset2, &cur_pid, sizeof(cur_pid))) break;
        if ((uint32_t)cur_pid == pid) return cur;
        uint64_t flink = 0;
        if (!intel_driver::ReadMemory(cur + kLinksOffset2, &flink, sizeof(flink)) || !flink) break;
        uint64_t next = flink - kLinksOffset2;
        if (next == system_eproc) break;
        cur = next;
    }
    return 0;
}

extern "C" int ac_driver_load(void) {
    if (g_loaded) return 0;
    NTSTATUS st = intel_driver::Load();
    if (!NT_SUCCESS(st)) {
        std::fprintf(stderr, "[ac_bypass] intel driver load failed status=0x%lx\n", static_cast<unsigned long>(st));
        return 1;
    }
    g_loaded = true;
    std::printf("[ac_bypass] iqvw64e ready\n");
    return 0;
}

extern "C" int ac_driver_loaded(void) { return g_loaded ? 1 : 0; }

extern "C" void ac_driver_unload(void) {
    if (!g_loaded) return;
    intel_driver::Unload();
    g_loaded = false;
    std::printf("[ac_bypass] iqvw64e unloaded\n");
}

extern "C" int ac_strip_protection(uint32_t pid, uint8_t *old_prot) {
    if (!g_loaded) return 1;
    if (old_prot) *old_prot = 0;
    uint64_t eproc = get_eprocess(pid);
    if (!eproc) {
        std::fprintf(stderr, "[ac_bypass] EPROCESS not found for pid=%u\n", pid);
        return 2;
    }
    uint8_t prot = 0;
    if (!intel_driver::ReadMemory(eproc + kEprocessProtectionOffset, &prot, sizeof(prot))) {
        std::fprintf(stderr, "[ac_bypass] read Protection failed\n");
        return 3;
    }
    if (old_prot) *old_prot = prot;
    uint8_t zero = 0;
    if (!intel_driver::WriteMemory(eproc + kEprocessProtectionOffset, &zero, sizeof(zero))) {
        std::fprintf(stderr, "[ac_bypass] write Protection failed\n");
        return 4;
    }
    std::printf("[ac_bypass] Protection stripped pid=%u old=0x%02x eproc=0x%llx\n", pid, prot, (unsigned long long)eproc);
    return 0;
}

extern "C" int ac_restore_protection(uint32_t pid, uint8_t old_prot) {
    if (!g_loaded) return 1;
    uint64_t eproc = get_eprocess(pid);
    if (!eproc) return 2;
    if (!intel_driver::WriteMemory(eproc + kEprocessProtectionOffset, &old_prot, sizeof(old_prot))) return 3;
    std::printf("[ac_bypass] Protection restored pid=%u val=0x%02x\n", pid, old_prot);
    return 0;
}

// ---------------- kernel-call stub infra ----------------
// Generic stub: calls a kernel function with up to 6 args.
// RCX points to struct Call6Params.
#pragma pack(push, 1)
struct Call8Params {
    uint64_t fn;       // +0x00
    uint64_t a1;       // +0x08
    uint64_t a2;       // +0x10
    uint64_t a3;       // +0x18
    uint64_t a4;       // +0x20
    uint64_t a5;       // +0x28
    uint64_t a6;       // +0x30
    uint64_t a7;       // +0x38
    uint64_t a8;       // +0x40
    uint64_t ret;      // +0x48
};
#pragma pack(pop)

static bool g_stub_ready = false;
static uint64_t g_stub_page = 0;

static bool ensure_stub() {
    if (g_stub_ready && g_stub_page) return true;
    // x64 shellcode (supports up to 8 stack args: rsp+0x20..0x38):
    // push rbx; mov rbx,rcx; sub rsp,0x50
    // mov rax,[rbx]; mov rcx,[rbx+0x08]; mov rdx,[rbx+0x10]; mov r8,[rbx+0x18]; mov r9,[rbx+0x20]
    // mov r10,[rbx+0x28]; mov [rsp+0x20],r10
    // mov r10,[rbx+0x30]; mov [rsp+0x28],r10
    // mov r10,[rbx+0x38]; mov [rsp+0x30],r10
    // mov r10,[rbx+0x40]; mov [rsp+0x38],r10
    // call rax; mov [rbx+0x48],rax; add rsp,0x50; pop rbx; ret
    static const uint8_t stub[] = {
        0x53,                                     // push rbx
        0x48, 0x89, 0xCB,                         // mov rbx, rcx
        0x48, 0x83, 0xEC, 0x50,                   // sub rsp, 0x50
        0x48, 0x8B, 0x03,                         // mov rax, [rbx]
        0x48, 0x8B, 0x4B, 0x08,                   // mov rcx, [rbx+0x08]
        0x48, 0x8B, 0x53, 0x10,                   // mov rdx, [rbx+0x10]
        0x4C, 0x8B, 0x43, 0x18,                   // mov r8,  [rbx+0x18]
        0x4C, 0x8B, 0x4B, 0x20,                   // mov r9,  [rbx+0x20]
        0x4C, 0x8B, 0x53, 0x28,                   // mov r10, [rbx+0x28]
        0x4C, 0x89, 0x54, 0x24, 0x20,             // mov [rsp+0x20], r10
        0x4C, 0x8B, 0x53, 0x30,                   // mov r10, [rbx+0x30]
        0x4C, 0x89, 0x54, 0x24, 0x28,             // mov [rsp+0x28], r10
        0x4C, 0x8B, 0x53, 0x38,                   // mov r10, [rbx+0x38]
        0x4C, 0x89, 0x54, 0x24, 0x30,             // mov [rsp+0x30], r10
        0x4C, 0x8B, 0x53, 0x40,                   // mov r10, [rbx+0x40]
        0x4C, 0x89, 0x54, 0x24, 0x38,             // mov [rsp+0x38], r10
        0xFF, 0xD0,                               // call rax
        0x48, 0x89, 0x43, 0x48,                   // mov [rbx+0x48], rax
        0x48, 0x83, 0xC4, 0x50,                   // add rsp, 0x50
        0x5B,                                     // pop rbx
        0xC3                                      // ret
    };

    g_stub_page = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!g_stub_page) {
        std::fprintf(stderr, "[ac_bypass] MmAllocateIndependentPagesEx for stub failed\n");
        return false;
    }
    intel_driver::MmSetPageProtection(g_stub_page, 0x1000, PAGE_EXECUTE_READWRITE);
    if (!intel_driver::WriteMemory(g_stub_page, (void*)stub, sizeof(stub))) {
        std::fprintf(stderr, "[ac_bypass] write stub failed\n");
        return false;
    }
    g_stub_ready = true;
    return true;
}

static bool call8(uint64_t fn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8, uint64_t* out_ret) {
    if (!ensure_stub()) return false;
    uint64_t params_page = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!params_page) return false;
    Call8Params p{};
    p.fn = fn; p.a1 = a1; p.a2 = a2; p.a3 = a3; p.a4 = a4; p.a5 = a5; p.a6 = a6; p.a7 = a7; p.a8 = a8; p.ret = 0;
    if (!intel_driver::WriteMemory(params_page, &p, sizeof(p))) {
        intel_driver::MmFreeIndependentPages(params_page, 0x1000);
        return false;
    }
    uint64_t ignored = 0;
    bool ok = intel_driver::CallKernelFunction<uint64_t>(&ignored, g_stub_page, params_page);
    Call8Params out{};
    if (!intel_driver::ReadMemory(params_page, &out, sizeof(out))) {
        intel_driver::MmFreeIndependentPages(params_page, 0x1000);
        return false;
    }
    intel_driver::MmFreeIndependentPages(params_page, 0x1000);
    if (out_ret) *out_ret = out.ret;
    return ok;
}

static bool call6(uint64_t fn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t* out_ret) {
    return call8(fn, a1, a2, a3, a4, a5, a6, 0, 0, out_ret);
}

static uint64_t kexp(const char* name) {
    uint64_t a = intel_driver::GetKernelModuleExport(intel_driver::ntoskrnlAddr, name);
    if (!a) std::fprintf(stderr, "[ac_bypass] export not found: %s\n", name);
    return a;
}

// open a kernel handle to target process via ZwOpenProcess (4 args) - direct CallKernelFunction
static HANDLE open_kernel_process_handle(uint32_t pid) {
    uint64_t fn = kexp("ZwOpenProcess");
    if (!fn) return nullptr;

    // allocate param block in kernel for OBJECT_ATTRIBUTES + CLIENT_ID + output handle
    uint64_t kparams = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!kparams) return nullptr;

    struct Params {
        HANDLE out_handle;
        OBJECT_ATTRIBUTES oa;
        CLIENT_ID cid;
    } p{};
    p.out_handle = nullptr;
    p.oa.Length = sizeof(OBJECT_ATTRIBUTES);
    p.cid.UniqueProcess = (HANDLE)(uintptr_t)pid;
    p.cid.UniqueThread = nullptr;
    intel_driver::WriteMemory(kparams, &p, sizeof(p));

    uint64_t k_out_handle = kparams + offsetof(Params, out_handle);
    uint64_t k_oa = kparams + offsetof(Params, oa);
    uint64_t k_cid = kparams + offsetof(Params, cid);

    // ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId)
    NTSTATUS st = 0;
    bool ok = intel_driver::CallKernelFunction<NTSTATUS>(&st, fn,
        k_out_handle,
        (uint64_t)(PROCESS_ALL_ACCESS),
        k_oa,
        k_cid);

    Params out{};
    intel_driver::ReadMemory(kparams, &out, sizeof(out));
    intel_driver::MmFreeIndependentPages(kparams, 0x1000);

    if (!ok || !NT_SUCCESS(st) || !out.out_handle) {
        std::fprintf(stderr, "[ac_bypass] ZwOpenProcess pid=%u st=0x%lx ok=%d\n", pid, (unsigned long)st, (int)ok);
        return nullptr;
    }
    return out.out_handle;
}

static void close_kernel_handle(HANDLE h) {
    if (!h) return;
    uint64_t fn = kexp("ZwClose");
    if (!fn) return;
    NTSTATUS st = 0;
    intel_driver::CallKernelFunction<NTSTATUS>(&st, fn, (uint64_t)h);
}

extern "C" int ac_kernel_alloc(uint32_t pid, uint64_t size, uint64_t *out_base) {
    if (!g_loaded || !out_base) return 1;
    *out_base = 0;
    HANDLE h = open_kernel_process_handle(pid);
    if (!h) return 2;

    uint64_t fn = kexp("ZwAllocateVirtualMemory");
    if (!fn) { close_kernel_handle(h); return 3; }

    // params block in kernel: base, region
    uint64_t kparams = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!kparams) { close_kernel_handle(h); return 4; }
    struct { uint64_t base; uint64_t region; } p{};
    p.base = 0; p.region = size;
    intel_driver::WriteMemory(kparams, &p, sizeof(p));

    uint64_t ret = 0;
    // ZwAllocateVirtualMemory(ProcessHandle, &BaseAddress, ZeroBits, &RegionSize, AllocationType, Protect)
    bool ok = call6(fn,
        (uint64_t)h,
        (uint64_t)kparams + 0,           // &base
        (uint64_t)0,                      // ZeroBits
        (uint64_t)kparams + 8,            // &region
        (uint64_t)(MEM_COMMIT | MEM_RESERVE),
        (uint64_t)PAGE_READWRITE,
        &ret);

    decltype(p) out{};
    intel_driver::ReadMemory(kparams, &out, sizeof(out));
    intel_driver::MmFreeIndependentPages(kparams, 0x1000);
    close_kernel_handle(h);

    if (!ok || (NTSTATUS)ret < 0 || out.base == 0) {
        std::fprintf(stderr, "[ac_bypass] ZwAllocateVirtualMemory st=0x%llx\n", (unsigned long long)ret);
        return 5;
    }
    *out_base = out.base;
    return 0;
}

extern "C" int ac_kernel_write(uint32_t pid, uint64_t dst, const void *src, uint64_t size) {
    if (!g_loaded || !src || !size) return 1;

    uint64_t fnLookup = kexp("PsLookupProcessByProcessId");
    uint64_t fnDeref  = kexp("ObfDereferenceObject");
    uint64_t fnCur    = kexp("PsGetCurrentProcess");
    if (!fnCur) fnCur = kexp("IoGetCurrentProcess");
    uint64_t fnCopy   = kexp("MmCopyVirtualMemory");
    if (!fnLookup || !fnDeref || !fnCur || !fnCopy) {
        std::fprintf(stderr, "[ac_bypass] exports missing: lookup=%llu deref=%llu cur=%llu copy=%llu\n",
            (unsigned long long)fnLookup, (unsigned long long)fnDeref,
            (unsigned long long)fnCur, (unsigned long long)fnCopy);
        return 3;
    }

    uint64_t target_eproc = 0;
    uint64_t ret = 0;
    // PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process)
    // pass kernel addr for out param
    uint64_t kout = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!kout) return 4;
    intel_driver::WriteMemory(kout, &target_eproc, sizeof(target_eproc));
    bool ok = call6(fnLookup, (uint64_t)pid, kout, 0, 0, 0, 0, &ret);
    intel_driver::ReadMemory(kout, &target_eproc, sizeof(target_eproc));
    if (!ok || (NTSTATUS)ret < 0 || !target_eproc) {
        std::fprintf(stderr, "[ac_bypass] PsLookupProcessByProcessId pid=%u st=0x%llx eproc=0x%llx\n",
            (unsigned)pid, (unsigned long long)ret, (unsigned long long)target_eproc);
        intel_driver::MmFreeIndependentPages(kout, 0x1000);
        return 2;
    }

    // current eproc
    uint64_t cur_eproc = 0;
    ok = call6(fnCur, 0, 0, 0, 0, 0, 0, &cur_eproc);
    if (!ok || !cur_eproc) {
        call6(fnDeref, target_eproc, 0, 0, 0, 0, 0, &ret);
        intel_driver::MmFreeIndependentPages(kout, 0x1000);
        return 5;
    }

    // kernel buffer with source bytes
    uint64_t kbuf_size = (size + 0xFFFULL) & ~0xFFFULL;
    uint64_t kbuf = intel_driver::MmAllocateIndependentPagesEx((uint32_t)kbuf_size);
    if (!kbuf) {
        call6(fnDeref, target_eproc, 0, 0, 0, 0, 0, &ret);
        intel_driver::MmFreeIndependentPages(kout, 0x1000);
        return 4;
    }
    if (!intel_driver::WriteMemory(kbuf, (void*)src, size)) {
        intel_driver::MmFreeIndependentPages(kbuf, (uint32_t)kbuf_size);
        call6(fnDeref, target_eproc, 0, 0, 0, 0, 0, &ret);
        intel_driver::MmFreeIndependentPages(kout, 0x1000);
        return 5;
    }

    // MmCopyVirtualMemory(FromProcess, FromAddress, ToProcess, ToAddress, BufferSize, PreviousMode, NumberOfBytesCopied)
    uint64_t bytes_copied = 0;
    intel_driver::WriteMemory(kout, &bytes_copied, sizeof(bytes_copied));
    ret = 0;
    ok = call8(fnCopy, cur_eproc, kbuf, target_eproc, dst, (uint64_t)size, 0 /*KernelMode*/, kout, 0, &ret);
    intel_driver::ReadMemory(kout, &bytes_copied, sizeof(bytes_copied));

    intel_driver::MmFreeIndependentPages(kbuf, (uint32_t)kbuf_size);
    call6(fnDeref, target_eproc, 0, 0, 0, 0, 0, &ret);
    intel_driver::MmFreeIndependentPages(kout, 0x1000);

    if (!ok || (NTSTATUS)ret < 0 || bytes_copied != size) {
        std::fprintf(stderr, "[ac_bypass] MmCopyVirtualMemory st=0x%llx copied=%llu/%llu\n",
            (unsigned long long)ret, (unsigned long long)bytes_copied, (unsigned long long)size);
        return 6;
    }
    return 0;
}
extern "C" int ac_kernel_protect(uint32_t pid, uint64_t addr, uint64_t size, uint32_t new_prot, uint32_t *old_prot) {
    if (!g_loaded) return 1;
    HANDLE h = open_kernel_process_handle(pid);
    if (!h) return 2;
    uint64_t fn = kexp("ZwProtectVirtualMemory");
    if (!fn) { close_kernel_handle(h); return 3; }

    uint64_t kparams = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!kparams) { close_kernel_handle(h); return 4; }
    struct { uint64_t base; uint64_t region; uint32_t oldp; uint32_t pad; } p{};
    p.base = addr; p.region = size; p.oldp = 0;
    intel_driver::WriteMemory(kparams, &p, sizeof(p));

    uint64_t ret = 0;
    // ZwProtectVirtualMemory(ProcessHandle, &BaseAddress, &RegionSize, NewProtect, &OldProtect)
    bool ok = call6(fn,
        (uint64_t)h,
        (uint64_t)kparams + 0,
        (uint64_t)kparams + 8,
        (uint64_t)new_prot,
        (uint64_t)kparams + 16,
        0,
        &ret);
    decltype(p) out{};
    intel_driver::ReadMemory(kparams, &out, sizeof(out));
    intel_driver::MmFreeIndependentPages(kparams, 0x1000);
    close_kernel_handle(h);
    if (old_prot) *old_prot = out.oldp;
    if (!ok || (NTSTATUS)ret < 0) {
        std::fprintf(stderr, "[ac_bypass] ZwProtectVirtualMemory st=0x%llx\n", (unsigned long long)ret);
        return 5;
    }
    return 0;
}

extern "C" int ac_kernel_create_thread(uint32_t pid, uint64_t entry, uint64_t param) {
    if (!g_loaded) return 1;
    HANDLE h = open_kernel_process_handle(pid);
    if (!h) return 2;

    // Prefer NtCreateThreadEx (exported by ntoskrnl). Signature (11 args) - too many.
    // Use RtlCreateUserThread(ProcessHandle, SecurityDescriptor, CreateSuspended, StackZeroBits,
    //   StackReserved, StackCommit, StartAddress, StartParameter, ThreadHandle, ClientId) = 10 args. Also many.
    // Simpler: use a small kernel stub that calls NtCreateThreadEx with all args.
    // Easier pragmatic route: call ZwCreateThread (older, 8 args) - not exported on x64.
    //
    // Pragmatic: allocate a dedicated stub for NtCreateThreadEx with hardcoded layout.
    // NtCreateThreadEx(&hThread, ACCESS, NULL, hProcess, entry, param, FALSE, 0, 0, 0, NULL)
    // 11 args - need special stub.

    uint64_t fn = kexp("NtCreateThreadEx");
    if (!fn) { close_kernel_handle(h); return 3; }

    // Build dedicated 11-arg stub
    uint64_t stub_page = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    uint64_t kparams = intel_driver::MmAllocateIndependentPagesEx(0x1000);
    if (!stub_page || !kparams) {
        if (stub_page) intel_driver::MmFreeIndependentPages(stub_page, 0x1000);
        if (kparams) intel_driver::MmFreeIndependentPages(kparams, 0x1000);
        close_kernel_handle(h);
        return 4;
    }

    // stub reads from [rcx+0..] = {fn, a1..a11, out}
    // We only need 11 args. x64 calling convention: rcx,rdx,r8,r9 + stack[0x20..]
    // 11 args => 7 on stack (args 5-11) => stack slots at 0x20,0x28,0x30,0x38,0x40,0x48,0x50
    static const uint8_t stub11[] = {
        0x53,                                     // push rbx
        0x48, 0x89, 0xCB,                         // mov rbx, rcx
        0x48, 0x81, 0xEC, 0x90, 0x00, 0x00, 0x00, // sub rsp, 0x90 (align + shadow)
        0x48, 0x8B, 0x03,                         // mov rax, [rbx]        fn
        0x48, 0x8B, 0x4B, 0x08,                   // mov rcx, [rbx+0x08]   a1
        0x48, 0x8B, 0x53, 0x10,                   // mov rdx, [rbx+0x10]   a2
        0x4C, 0x8B, 0x43, 0x18,                   // mov r8,  [rbx+0x18]   a3
        0x4C, 0x8B, 0x4B, 0x20,                   // mov r9,  [rbx+0x20]   a4
        0x4C, 0x8B, 0x53, 0x28, 0x4C, 0x89, 0x54, 0x24, 0x20, // mov r10,[rbx+0x28]; mov [rsp+0x20],r10  a5
        0x4C, 0x8B, 0x53, 0x30, 0x4C, 0x89, 0x54, 0x24, 0x28, // a6
        0x4C, 0x8B, 0x53, 0x38, 0x4C, 0x89, 0x54, 0x24, 0x30, // a7
        0x4C, 0x8B, 0x53, 0x40, 0x4C, 0x89, 0x54, 0x24, 0x38, // a8
        0x4C, 0x8B, 0x53, 0x48, 0x4C, 0x89, 0x54, 0x24, 0x40, // a9
        0x4C, 0x8B, 0x53, 0x50, 0x4C, 0x89, 0x54, 0x24, 0x48, // a10
        0x4C, 0x8B, 0x53, 0x58, 0x4C, 0x89, 0x54, 0x24, 0x50, // a11
        0xFF, 0xD0,                               // call rax
        0x48, 0x89, 0x43, 0x60,                   // mov [rbx+0x60], rax
        0x48, 0x81, 0xC4, 0x90, 0x00, 0x00, 0x00, // add rsp, 0x90
        0x5B,                                     // pop rbx
        0xC3                                      // ret
    };
    intel_driver::MmSetPageProtection(stub_page, 0x1000, PAGE_EXECUTE_READWRITE);
    intel_driver::WriteMemory(stub_page, (void*)stub11, sizeof(stub11));

    // params layout
    struct P11 {
        uint64_t fn;
        uint64_t a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11;
        uint64_t ret;
    } par{};
    uint64_t out_thread = 0;
    // write out_thread slot at start of kparams+0x200
    uint64_t thread_handle_slot = kparams + 0x200;
    intel_driver::WriteMemory(thread_handle_slot, &out_thread, sizeof(out_thread));

    // NtCreateThreadEx(OUT PHANDLE, ACCESS, POBJECT_ATTRIBUTES, ProcessHandle,
    //   StartRoutine, Argument, CreateFlags, ZeroBits, StackSize, MaxStackSize, AttributeList)
    par.fn = fn;
    par.a1 = thread_handle_slot;                // &ThreadHandle
    par.a2 = THREAD_ALL_ACCESS;
    par.a3 = 0;                                 // ObjectAttributes
    par.a4 = (uint64_t)h;                       // ProcessHandle
    par.a5 = entry;                             // StartRoutine
    par.a6 = param;                             // Argument
    par.a7 = 0;                                 // CreateFlags (0 = run immediately)
    par.a8 = 0;                                 // ZeroBits
    par.a9 = 0;                                 // StackSize
    par.a10 = 0;                                // MaximumStackSize
    par.a11 = 0;                                // AttributeList
    par.ret = 0xDEAD;
    intel_driver::WriteMemory(kparams, &par, sizeof(par));

    uint64_t ignored = 0;
    bool ok = intel_driver::CallKernelFunction<uint64_t>(&ignored, stub_page, kparams);
    P11 outp{};
    intel_driver::ReadMemory(kparams, &outp, sizeof(outp));
    uint64_t remote_thread = 0;
    intel_driver::ReadMemory(thread_handle_slot, &remote_thread, sizeof(remote_thread));

    intel_driver::MmFreeIndependentPages(stub_page, 0x1000);
    intel_driver::MmFreeIndependentPages(kparams, 0x1000);
    close_kernel_handle(h);

    if (!ok || (NTSTATUS)outp.ret < 0) {
        std::fprintf(stderr, "[ac_bypass] NtCreateThreadEx st=0x%llx\n", (unsigned long long)outp.ret);
        return 5;
    }
    std::printf("[ac_bypass] NtCreateThreadEx ok thread=0x%llx\n", (unsigned long long)remote_thread);
    // close remote thread handle via kernel? it's a kernel handle in target context - leak is minor; skip
    return 0;
}






