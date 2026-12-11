#include "manual_map.hpp"
#include "ac_bypass.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>

#pragma comment(lib, "user32.lib")

namespace stealth {

static std::string narrow(const std::wstring& ws) {
    if (ws.empty()) return {};
    std::string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) out.push_back((wc >= 0x20 && wc < 0x7f) ? (char)wc : '?');
    return out;
}

static std::wstring lower_w(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
    return s;
}

std::vector<uint8_t> ManualMapper::read_file(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    auto sz = f.tellg();
    if (sz <= 0) return {};
    std::vector<uint8_t> buf((size_t)sz);
    f.seekg(0, std::ios::beg);
    f.read((char*)buf.data(), sz);
    return buf;
}

uint32_t ManualMapper::find_pid_by_name(const std::wstring& name) {
    std::wstring needle = lower_w(name);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    uint32_t pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring exe = lower_w(pe.szExeFile);
            if (exe == needle) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

MapResult ManualMapper::map_dll_into_process_name(const std::wstring& process_name, const std::wstring& dll_path, const MapOptions& opt) {
    MapResult r;
    uint32_t pid = find_pid_by_name(process_name);
    if (!pid) { r.stage = "find_pid"; r.last_error = GetLastError(); return r; }
    return map_dll_into_pid(pid, dll_path, opt);
}

// Context passed to remote shellcode. Pointers are in remote address space.
struct RemoteMapContext {
    using FnDllMain = BOOL(WINAPI*)(HINSTANCE, DWORD, LPVOID);
    using FnRtlAddFunctionTable = BOOLEAN(NTAPI*)(PRUNTIME_FUNCTION, DWORD, DWORD64);

    FnDllMain DllMain;
    FnRtlAddFunctionTable RtlAddFunctionTable;
    PVOID ImageBase;
    PVOID TlsCallbacksArray; // pointer to first callback pointer (NULL-terminated array) in remote memory
    DWORD EntryCount;        // number of RUNTIME_FUNCTION entries
    PVOID FunctionTable;     // PRUNTIME_FUNCTION in remote memory
    DWORD _pad;
    NTSTATUS seh_status;
    NTSTATUS dllmain_status;
};

// x64 shellcode that runs in target process.
// RCX = pointer to RemoteMapContext (Windows x64 ABI first arg).
// Calls RtlAddFunctionTable (if present), then TLS callbacks, then DllMain.
// Returns DllMain BOOL in RAX.
// Written as bytes to avoid compiler layout dependency.
static std::vector<uint8_t> build_remote_stub() {
    // x64 stub. RCX = RemoteMapContext*.
    // Preserves non-volatile RBX/RSI. Calls RtlAddFunctionTable, TLS callbacks, DllMain.
    std::vector<uint8_t> c;
    auto B = [&](std::initializer_list<uint8_t> bytes) { for (auto b : bytes) c.push_back(b); };

    B({0x53});                               // push rbx
    B({0x56});                               // push rsi
    B({0x48,0x83,0xEC,0x28});                // sub rsp, 28h (shadow+align)
    B({0x48,0x89,0xCB});                     // mov rbx, rcx

    // SEH registration: if (FunctionTable && EntryCount && RtlAddFunctionTable)
    B({0x48,0x83,0x7B,0x28,0x00});          // cmp qword ptr [rbx+28h], 0
    B({0x74,0x1E});                          // je no_seh
    B({0x83,0x7B,0x20,0x00});                // cmp dword ptr [rbx+20h], 0
    B({0x74,0x19});                          // je no_seh
    B({0x48,0x83,0x7B,0x08,0x00});          // cmp qword ptr [rbx+08h], 0
    B({0x74,0x14});                          // je no_seh
    B({0x48,0x8B,0x4B,0x28});                // mov rcx, [rbx+28h] ; FunctionTable
    B({0x8B,0x53,0x20});                     // mov edx, [rbx+20h] ; EntryCount
    B({0x4C,0x8B,0x43,0x10});                // mov r8,  [rbx+10h] ; ImageBase
    B({0xFF,0x53,0x08});                     // call qword ptr [rbx+08h]
    B({0x88,0x43,0x30});                     // mov [rbx+30h], al  ; seh_status

    // TLS callbacks
    B({0x48,0x8B,0x73,0x18});               // mov rsi, [rbx+18h] ; callbacks array
    B({0x48,0x85,0xF6});                     // test rsi, rsi
    B({0x74,0x1A});                          // je no_tls
    // tls_loop:
    B({0x48,0x8B,0x06});                     // mov rax, [rsi]
    B({0x48,0x85,0xC0});                     // test rax, rax
    B({0x74,0x12});                          // je no_tls
    B({0x48,0x8B,0x4B,0x10});                // mov rcx, [rbx+10h] ; ImageBase
    B({0xBA,0x01,0x00,0x00,0x00});          // mov edx, 1 (DLL_PROCESS_ATTACH)
    B({0x45,0x31,0xC0});                     // xor r8d, r8d
    B({0xFF,0xD0});                          // call rax
    B({0x48,0x83,0xC6,0x08});                // add rsi, 8
    B({0xEB,0xE8});                          // jmp tls_loop

    // DllMain(ImageBase, DLL_PROCESS_ATTACH, NULL)
    B({0x48,0x8B,0x4B,0x10});                // mov rcx, [rbx+10h]
    B({0xBA,0x01,0x00,0x00,0x00});          // mov edx, 1
    B({0x45,0x31,0xC0});                     // xor r8d, r8d
    B({0xFF,0x13});                          // call qword ptr [rbx]
    B({0x89,0x43,0x34});                     // mov [rbx+34h], eax

    B({0x48,0x83,0xC4,0x28});                // add rsp, 28h
    B({0x5E});                               // pop rsi
    B({0x5B});                               // pop rbx
    B({0xC3});                               // ret

    return c;
}

static DWORD section_protect(DWORD characteristics) {
    bool x = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    bool r = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    bool w = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    if (x && w) return PAGE_EXECUTE_READWRITE; // rare, but keep functional
    if (x && r) return PAGE_EXECUTE_READ;
    if (x)      return PAGE_EXECUTE_READ;
    if (w)      return PAGE_READWRITE;
    if (r)      return PAGE_READONLY;
    return PAGE_NOACCESS;
}

MapResult ManualMapper::map_dll_into_pid(uint32_t pid, const std::wstring& dll_path, const MapOptions& opt) {
    MapResult r;
    if (!sys_ready || !sys.ok()) { r.stage = "syscalls_init"; return r; }

    auto file = read_file(dll_path);
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) { r.stage = "read_file"; return r; }

    auto* dos = (IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { r.stage = "dos_sig"; return r; }
    auto* nt = (IMAGE_NT_HEADERS*)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { r.stage = "nt_sig"; return r; }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) { r.stage = "arch_not_x64"; return r; }
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) { r.stage = "not_dll"; return r; }

    SIZE_T image_size = nt->OptionalHeader.SizeOfImage;
    uintptr_t preferred = (uintptr_t)nt->OptionalHeader.ImageBase;

    // Open target process
    HANDLE hProc = nullptr;
    OBJECT_ATTRIBUTES oa{}; InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    CLIENT_ID_FULL cid{}; cid.UniqueProcess = (HANDLE)(uintptr_t)pid; cid.UniqueThread = nullptr;
    // Minimal rights; avoids PROCESS_ALL_ACCESS flag that some ObCallbacks strip/block
    ACCESS_MASK access =
        PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE;
    NTSTATUS st = sys.NtOpenProcess(&hProc, access, &oa, (PCLIENT_ID)&cid);
    if (!NT_SUCCESS(st) || !hProc) {
        // fallback: broader access
        st = sys.NtOpenProcess(&hProc, PROCESS_ALL_ACCESS, &oa, (PCLIENT_ID)&cid);
    }
    if (NT_SUCCESS(st) && hProc) {
        std::fprintf(stderr, "[+] Opened process handle (direct) pid=%u\n", (unsigned)pid);
    }
    if (!NT_SUCCESS(st) || !hProc) {
        std::fprintf(stderr, "[!] Direct open failed: 0x%08X, trying handle hijack...\n", (unsigned)st);
        // fallback: duplicate an existing handle to target from other processes (bypasses some ObCallbacks)
        using PFN_NtQuerySystemInformation = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        using PFN_NtDuplicateObject = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
        using PFN_NtQueryInformationProcess = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
        auto pNtQSI = (PFN_NtQuerySystemInformation)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
        auto pNtDup = (PFN_NtDuplicateObject)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDuplicateObject");
        auto pNtQIP = (PFN_NtQueryInformationProcess)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
        if (pNtQSI && pNtDup && pNtQIP) {
            ULONG bufSize = 0x20000;
            std::vector<uint8_t> buf(bufSize);
            NTSTATUS qst = 0;
            for (int tries = 0; tries < 6; ++tries) {
                qst = pNtQSI((SYSTEM_INFORMATION_CLASS)64, buf.data(), (ULONG)buf.size(), &bufSize);
                if (qst == (NTSTATUS)0xC0000004) { buf.resize(bufSize + 0x10000); continue; }
                break;
            }
            if (NT_SUCCESS(qst)) {
#pragma pack(push,1)
                struct SHE { PVOID Object; ULONG_PTR UniqueProcessId; ULONG_PTR HandleValue; ULONG GrantedAccess; USHORT CreatorBackTraceIndex; USHORT ObjectTypeIndex; ULONG HandleAttributes; ULONG Reserved; };
                struct SHEI { ULONG_PTR NumberOfHandles; ULONG_PTR Reserved; SHE Handles[1]; };
#pragma pack(pop)
                auto* ei = (SHEI*)buf.data();
                ULONG_PTR en = ei->NumberOfHandles;
                DWORD myPid = GetCurrentProcessId();
                for (ULONG_PTR i = 0; i < en && !hProc; ++i) {
                    auto& hh = ei->Handles[i];
                    if ((DWORD)hh.UniqueProcessId == myPid) continue;
                    if (!(hh.GrantedAccess & (PROCESS_VM_OPERATION | PROCESS_VM_WRITE))) continue;
                    HANDLE srcProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, (DWORD)hh.UniqueProcessId);
                    if (!srcProc) continue;
                    HANDLE dup = nullptr;
                    NTSTATUS dst = pNtDup(srcProc, (HANDLE)hh.HandleValue, GetCurrentProcess(), &dup, access, 0, 0);
                    if (NT_SUCCESS(dst) && dup) {
                        struct PBI { PVOID Reserved1; PVOID PebBaseAddress; PVOID Reserved2[2]; ULONG_PTR UniqueProcessId; PVOID Reserved3; } pbi{};
                        ULONG retLen = 0;
                        NTSTATUS q = pNtQIP(dup, (PROCESSINFOCLASS)0, &pbi, sizeof(pbi), &retLen);
                        if (NT_SUCCESS(q) && (DWORD)pbi.UniqueProcessId == pid) {
                            hProc = dup; st = 0;
                            std::fprintf(stderr, "[+] Handle hijacked via PID %lu\n", (unsigned long)hh.UniqueProcessId);
                        } else {
                            CloseHandle(dup);
                        }
                    }
                    CloseHandle(srcProc);
                }
            }
        }
    }
    if (!NT_SUCCESS(st) || !hProc) { r.stage = "open_process"; r.last_error = (uint32_t)st; return r; }

    auto cleanup = [&](void*) { if (hProc) CloseHandle(hProc); hProc = nullptr; };
    struct Guard { decltype(cleanup) fn; void* p; ~Guard(){ fn(p); } } guard{cleanup, nullptr};

    // Allocate remote image (NtAllocateVirtualMemory; fallback: NtCreateSection+NtMapViewOfSection)
    PVOID remote = nullptr;
    PVOID local_mapped_view = nullptr; // when using section mapping, we write via this local view
    HANDLE hImageSection = nullptr;
    bool use_kernel_transport = false;
    auto map_section = [&](SIZE_T sz, PVOID& out_remote, PVOID& out_local, HANDLE& out_sec) -> NTSTATUS {
        out_remote = nullptr; out_local = nullptr; out_sec = nullptr;
        using PFN_NtCreateSection = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
        using PFN_NtMapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, DWORD, ULONG, ULONG);
        using PFN_NtUnmapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, PVOID);
        HMODULE ntdllMod = GetModuleHandleA("ntdll.dll");
        auto pCreate = (PFN_NtCreateSection)(void*)GetProcAddress(ntdllMod, "NtCreateSection");
        auto pMap    = (PFN_NtMapViewOfSection)(void*)GetProcAddress(ntdllMod, "NtMapViewOfSection");
        auto pUnmap  = (PFN_NtUnmapViewOfSection)(void*)GetProcAddress(ntdllMod, "NtUnmapViewOfSection");
        if (!pCreate || !pMap || !pUnmap) return STATUS_NOT_SUPPORTED;
        const ACCESS_MASK SECTION_ALL = 0xF001F;
        const ULONG SEC_COMMIT_FLAG = 0x08000000;
        const DWORD ViewUnmapFlag = 2; // ViewUnmap
        LARGE_INTEGER maxSz{}; maxSz.QuadPart = (LONGLONG)sz;
        HANDLE sec = nullptr;
        // try RWX section first, then RW (less suspicious / some policies block RWX)
        NTSTATUS s = pCreate(&sec, SECTION_ALL, nullptr, &maxSz, PAGE_EXECUTE_READWRITE, SEC_COMMIT_FLAG, nullptr);
        if (!NT_SUCCESS(s) || !sec) {
            sec = nullptr;
            s = pCreate(&sec, SECTION_ALL, nullptr, &maxSz, PAGE_READWRITE, SEC_COMMIT_FLAG, nullptr);
        }
        if (!NT_SUCCESS(s) || !sec) return s ? s : STATUS_ACCESS_DENIED;
        PVOID lview = nullptr; SIZE_T vsz = 0;
        s = pMap(sec, GetCurrentProcess(), &lview, 0, 0, nullptr, &vsz, ViewUnmapFlag, 0, PAGE_READWRITE);
        if (!NT_SUCCESS(s) || !lview) { CloseHandle(sec); return s ? s : STATUS_ACCESS_DENIED; }
        // map remote as RW first; protection fixed later per-section
        PVOID rview = nullptr; SIZE_T rvsz = 0;
        s = pMap(sec, hProc, &rview, 0, 0, nullptr, &rvsz, ViewUnmapFlag, 0, PAGE_READWRITE);
        if (!NT_SUCCESS(s) || !rview) {
            // retry with RWX view
            rview = nullptr; rvsz = 0;
            s = pMap(sec, hProc, &rview, 0, 0, nullptr, &rvsz, ViewUnmapFlag, 0, PAGE_EXECUTE_READWRITE);
        }
        if (!NT_SUCCESS(s) || !rview) { pUnmap(GetCurrentProcess(), lview); CloseHandle(sec); return s ? s : STATUS_ACCESS_DENIED; }
        out_remote = rview; out_local = lview; out_sec = sec;
        return STATUS_SUCCESS;
    };

    // Kernel transport DESATIVADO: causou BSOD (instabilidade no hook/call ring0).
    // Mantém apenas strip de Protection; aloc/write/protect ficam em usermode.
    const char* _kt = std::getenv("JAROSVMAN_KERNEL_TRANSPORT");
    const bool allow_kernel_transport = (_kt && _kt[0] == '1');
    if (allow_kernel_transport) std::fprintf(stderr, "[*] kernel-transport ENABLED (stub fixed; test only)\n");
    if (allow_kernel_transport && ac_driver_loaded()) {
        uint64_t kbase = 0;
        int ka = ac_kernel_alloc(pid, (uint64_t)image_size, &kbase);
        if (ka == 0 && kbase != 0) {
            remote = (PVOID)(uintptr_t)kbase;
            use_kernel_transport = true;
            st = 0;
            std::printf("[+] alloc_remote via kernel: 0x%llx\n", (unsigned long long)kbase);
        } else {
            std::fprintf(stderr, "[!] kernel alloc failed (%d), falling back to usermode\n", ka);
        }
    }

    if (!remote && !opt.randomize_base) {
        remote = (PVOID)preferred;
        SIZE_T sz = image_size;
        st = sys.NtAllocateVirtualMemory(hProc, &remote, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(st)) remote = nullptr;
    }
    if (!remote) {
        SIZE_T sz = image_size;
        st = sys.NtAllocateVirtualMemory(hProc, &remote, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(st) || !remote) {
            NTSTATUS st_alloc = st;
            // fallback: section mapping
            NTSTATUS st2 = map_section(image_size, remote, local_mapped_view, hImageSection);
            if (!NT_SUCCESS(st2) || !remote) {
                // fallback: VirtualAllocEx (win32 path)
                remote = VirtualAllocEx(hProc, nullptr, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (remote) {
                    st = 0;
                } else {
                    // last resort: kernel alloc DESATIVADO (instável/BSOD). Mantido para referência.
                    if (false && ac_driver_loaded()) {
                        uint64_t kbase = 0;
                        int ka = ac_kernel_alloc(pid, (uint64_t)image_size, &kbase);
                        if (ka == 0 && kbase != 0) {
                            remote = (PVOID)(uintptr_t)kbase;
                            use_kernel_transport = true;
                            st = 0;
                            std::printf("[+] alloc_remote via kernel (fallback): 0x%llx\n", (unsigned long long)kbase);
                        }
                    }
                    if (!remote) {
                        r.stage = "alloc_remote";
                        r.last_error = NT_SUCCESS(st2) ? (uint32_t)st_alloc : (uint32_t)st2;
                        std::fprintf(stderr, "[!] alloc_remote: ntalloc=0x%08X section=0x%08X valloc=FAILED\n", (unsigned)st_alloc, (unsigned)st2);
                        return r;
                    }
                }
            } else {
                st = st2;
            }
        }
    }

    uintptr_t base = (uintptr_t)remote;
    uint8_t* local = nullptr;
    bool local_is_mapped_view = false;
    if (local_mapped_view) {
        local = (uint8_t*)local_mapped_view;
        local_is_mapped_view = true;
    } else {
        local = (uint8_t*)VirtualAlloc(nullptr, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!local) { r.stage = "alloc_local"; return r; }
    }
    struct LocalGuard {
        uint8_t* p; bool mapped; HANDLE sec; HANDLE hProc;
        ~LocalGuard(){
            if (!p) return;
            if (mapped) {
                using PFN_Unmap = NTSTATUS(NTAPI*)(HANDLE, PVOID);
                auto pUnmap = (PFN_Unmap)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
                if (pUnmap) pUnmap(GetCurrentProcess(), p);
                if (sec) CloseHandle(sec);
            } else {
                VirtualFree(p, 0, MEM_RELEASE);
            }
        }
    } lguard{local, local_is_mapped_view, hImageSection, hProc};

    // Copy headers
    memcpy(local, file.data(), nt->OptionalHeader.SizeOfHeaders);

    // Copy sections
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData && sec[i].PointerToRawData) {
            memcpy(local + sec[i].VirtualAddress,
                   file.data() + sec[i].PointerToRawData,
                   sec[i].SizeOfRawData);
        }
    }

    // Fixup pointers to local mapped headers
    auto* ldos = (IMAGE_DOS_HEADER*)local;
    auto* lnt = (IMAGE_NT_HEADERS*)(local + ldos->e_lfanew);
    uintptr_t delta = base - (uintptr_t)lnt->OptionalHeader.ImageBase;

    // Relocations
    if (delta != 0) {
        auto& relocDir = lnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (relocDir.VirtualAddress && relocDir.Size) {
            auto* reloc = (IMAGE_BASE_RELOCATION*)(local + relocDir.VirtualAddress);
            size_t processed = 0;
            while (processed < relocDir.Size && reloc->SizeOfBlock) {
                size_t count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                auto* entry = (WORD*)((uint8_t*)reloc + sizeof(IMAGE_BASE_RELOCATION));
                for (size_t i = 0; i < count; ++i) {
                    WORD type = entry[i] >> 12;
                    WORD off = entry[i] & 0xFFF;
                    if (type == IMAGE_REL_BASED_DIR64) {
                        auto* p64 = (uintptr_t*)(local + reloc->VirtualAddress + off);
                        *p64 += delta;
                    } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                        auto* p32 = (uint32_t*)(local + reloc->VirtualAddress + off);
                        *p32 += (uint32_t)delta;
                    } else if (type == IMAGE_REL_BASED_HIGH) {
                        auto* p16 = (uint16_t*)(local + reloc->VirtualAddress + off);
                        *p16 += HIWORD((uint32_t)delta);
                    } else if (type == IMAGE_REL_BASED_LOW) {
                        auto* p16 = (uint16_t*)(local + reloc->VirtualAddress + off);
                        *p16 += LOWORD((uint32_t)delta);
                    }
                    // IMAGE_REL_BASED_ABSOLUTE -> skip
                }
                processed += reloc->SizeOfBlock;
                reloc = (IMAGE_BASE_RELOCATION*)((uint8_t*)reloc + reloc->SizeOfBlock);
            }
        }
    }

    // Imports
    {
        auto& impDir = lnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (impDir.VirtualAddress && impDir.Size) {
            auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(local + impDir.VirtualAddress);
            for (; desc->Name; ++desc) {
                const char* modName = (const char*)(local + desc->Name);
                HMODULE mod = GetModuleHandleA(modName);
                if (!mod) mod = LoadLibraryA(modName);
                if (!mod) { r.stage = std::string("import_load:") + modName; r.last_error = GetLastError(); return r; }

                auto* thunk = (IMAGE_THUNK_DATA*)(local + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
                auto* iat = (IMAGE_THUNK_DATA*)(local + desc->FirstThunk);
                for (; thunk->u1.AddressOfData; ++thunk, ++iat) {
                    FARPROC fn = nullptr;
                    if (IMAGE_SNAP_BY_ORDINAL(thunk->u1.Ordinal)) {
                        fn = GetProcAddress(mod, (LPCSTR)IMAGE_ORDINAL(thunk->u1.Ordinal));
                    } else {
                        auto* ibn = (IMAGE_IMPORT_BY_NAME*)(local + thunk->u1.AddressOfData);
                        fn = GetProcAddress(mod, (LPCSTR)ibn->Name);
                        if (!fn) {
                            // Fallback for forwarded exports sometimes not resolved by name; rare.
                        }
                    }
                    if (!fn) { r.stage = std::string("import_resolve:") + modName; r.last_error = GetLastError(); return r; }
                    iat->u1.Function = (ULONGLONG)fn;
                }
            }
        }
    }

    // Delay imports
    {
        auto& delayDir = lnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
        if (delayDir.VirtualAddress && delayDir.Size) {
            auto* dd = (IMAGE_DELAYLOAD_DESCRIPTOR*)(local + delayDir.VirtualAddress);
            for (; dd->DllNameRVA; ++dd) {
                const char* modName = (const char*)(local + dd->DllNameRVA);
                HMODULE mod = GetModuleHandleA(modName);
                if (!mod) mod = LoadLibraryA(modName);
                if (!mod) continue; // delay imports are optional
                auto* nameTable = (IMAGE_THUNK_DATA*)(local + dd->ImportNameTableRVA);
                auto* iat = (IMAGE_THUNK_DATA*)(local + dd->ImportAddressTableRVA);
                for (; nameTable->u1.AddressOfData; ++nameTable, ++iat) {
                    FARPROC fn = nullptr;
                    if (IMAGE_SNAP_BY_ORDINAL(nameTable->u1.Ordinal)) {
                        fn = GetProcAddress(mod, (LPCSTR)IMAGE_ORDINAL(nameTable->u1.Ordinal));
                    } else {
                        auto* ibn = (IMAGE_IMPORT_BY_NAME*)(local + nameTable->u1.AddressOfData);
                        fn = GetProcAddress(mod, (LPCSTR)ibn->Name);
                    }
                    if (fn) iat->u1.Function = (ULONGLONG)fn;
                }
            }
        }
    }

    // Prepare TLS callbacks list (remote pointers)
    std::vector<uintptr_t> tls_callbacks;
    if (opt.call_tls) {
        auto& tlsDir = lnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        if (tlsDir.VirtualAddress && tlsDir.Size) {
            auto* tls = (IMAGE_TLS_DIRECTORY*)(local + tlsDir.VirtualAddress);
            // AddressOfCallBacks is a VA pointing to array of callback VAs, terminated by NULL
            if (tls->AddressOfCallBacks) {
                uintptr_t callbacks_va = (uintptr_t)tls->AddressOfCallBacks;
                // Convert VA to local offset
                uintptr_t image_base_local = (uintptr_t)lnt->OptionalHeader.ImageBase; // original preferred
                // But we already patched relocations; AddressOfCallBacks itself was relocated to point to new base.
                uintptr_t local_ptr = (uintptr_t)local + (callbacks_va - base);
                auto* cb = (PIMAGE_TLS_CALLBACK*)local_ptr;
                // Safety: ensure pointer is inside our local buffer
                if ((uint8_t*)cb >= local && (uint8_t*)cb < local + image_size) {
                    while (*cb) {
                        tls_callbacks.push_back((uintptr_t)*cb);
                        ++cb;
                        if ((uint8_t*)cb >= local + image_size) break;
                    }
                }
            }
        }
    }
    tls_callbacks.push_back(0); // null terminator

    // Build remote context + stub
    RemoteMapContext ctx{};
    ctx.DllMain = (RemoteMapContext::FnDllMain)(base + lnt->OptionalHeader.AddressOfEntryPoint);
    ctx.RtlAddFunctionTable = (RemoteMapContext::FnRtlAddFunctionTable)(void*)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAddFunctionTable");
    ctx.ImageBase = (PVOID)base;
    ctx.TlsCallbacksArray = nullptr;
    ctx.EntryCount = 0;
    ctx.FunctionTable = nullptr;
    ctx.seh_status = 0;
    ctx.dllmain_status = 0xFFFFFFFF;

    // Exception table (.pdata)
    auto& excDir = lnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (opt.register_seh && excDir.VirtualAddress && excDir.Size) {
        ctx.FunctionTable = (PVOID)(base + excDir.VirtualAddress);
        ctx.EntryCount = (DWORD)(excDir.Size / sizeof(RUNTIME_FUNCTION));
    }

    auto stub = build_remote_stub();

    // Layout in remote: [image][tls_callbacks array][context][stub]
    // We already allocated image_size; append extra block for our metadata.
    size_t extra_size = (tls_callbacks.size() * sizeof(uintptr_t)) + sizeof(RemoteMapContext) + stub.size() + 64;
    PVOID extra_remote = nullptr;
    SIZE_T extra_sz = extra_size;
    HANDLE hExtraSection = nullptr;
    PVOID extra_local_view = nullptr;
    if (use_kernel_transport) {
        uint64_t kextra = 0;
        int ka = ac_kernel_alloc(pid, (uint64_t)extra_sz, &kextra);
        if (ka == 0 && kextra != 0) {
            extra_remote = (PVOID)(uintptr_t)kextra;
            st = 0;
            std::printf("[+] alloc_extra via kernel: 0x%llx\n", (unsigned long long)kextra);
        } else {
            st = (NTSTATUS)0xC0000001;
            r.stage = "alloc_extra"; r.last_error = (uint32_t)ka; return r;
        }
    } else {
        st = sys.NtAllocateVirtualMemory(hProc, &extra_remote, 0, &extra_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(st) || !extra_remote) {
            // fallback: section mapping for extra blob
            auto pCreate = (PFN_NtCreateSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateSection");
            auto pMap    = (PFN_NtMapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
            auto pUnmap  = (PFN_NtUnmapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
            if (pCreate && pMap && pUnmap) {
                LARGE_INTEGER maxSz{}; maxSz.QuadPart = (LONGLONG)extra_sz;
                HANDLE sec = nullptr;
                NTSTATUS s2 = pCreate(&sec, SECTION_ALL_ACCESS, nullptr, &maxSz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, nullptr);
                if (NT_SUCCESS(s2) && sec) {
                    PVOID lview = nullptr; SIZE_T vsz = 0;
                    s2 = pMap(sec, GetCurrentProcess(), &lview, 0, 0, nullptr, &vsz, ViewUnmap, 0, PAGE_READWRITE);
                    if (NT_SUCCESS(s2) && lview) {
                        PVOID rview = nullptr; SIZE_T rvsz = 0;
                        s2 = pMap(sec, hProc, &rview, 0, 0, nullptr, &rvsz, ViewUnmap, 0, PAGE_EXECUTE_READWRITE);
                        if (NT_SUCCESS(s2) && rview) { extra_remote = rview; extra_local_view = lview; hExtraSection = sec; st = s2; }
                        else { pUnmap(GetCurrentProcess(), lview); CloseHandle(sec); }
                    } else { CloseHandle(sec); }
                }
            }
            if (!extra_remote) {
                // final fallback: allocate in remote via VirtualAllocEx (win32 path)
                extra_remote = VirtualAllocEx(hProc, nullptr, extra_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (extra_remote) st = 0;
            }
            if (!extra_remote) { r.stage = "alloc_extra"; r.last_error = (uint32_t)st; return r; }
        }
    }

    auto extra_base = (uintptr_t)extra_remote;
    std::vector<uint8_t> extra_blob(extra_sz, 0);
    size_t off = 0;
    // tls callbacks array
    uintptr_t remote_tls_array = extra_base + off;
    memcpy(extra_blob.data() + off, tls_callbacks.data(), tls_callbacks.size() * sizeof(uintptr_t));
    off += tls_callbacks.size() * sizeof(uintptr_t);
    // align
    off = (off + 15) & ~size_t(15);
    // context
    ctx.TlsCallbacksArray = (PVOID)remote_tls_array;
    uintptr_t remote_ctx = extra_base + off;
    memcpy(extra_blob.data() + off, &ctx, sizeof(ctx));
    off += sizeof(ctx);
    off = (off + 15) & ~size_t(15);
    // stub
    uintptr_t remote_stub = extra_base + off;
    memcpy(extra_blob.data() + off, stub.data(), stub.size());
    off += stub.size();

    // Wipe PE header in local image before writing (stealth)
    if (opt.clear_pe_header) {
        size_t hdr = lnt->OptionalHeader.SizeOfHeaders;
        // Keep first bytes? No, wipe fully for stealth. Loader already done.
        memset(local, 0, hdr);
    } else if (opt.wipe_headers) {
        // Minimal wipe: DOS header + NT headers
        memset(local, 0, sizeof(IMAGE_DOS_HEADER));
        if (ldos->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= image_size) {
            memset(local + ldos->e_lfanew, 0, sizeof(IMAGE_NT_HEADERS));
        }
    }

    // Scrub section names in local header copy (section table is inside headers; if headers wiped this is redundant)
    if (opt.scrub_section_names && !opt.clear_pe_header) {
        // Section table was in headers area we may have partially wiped; skip safely.
    }

    // Write image to remote (skip if section-mapped: local view is same section)
    if (!local_is_mapped_view) {
        if (use_kernel_transport) {
            int kw = ac_kernel_write(pid, (uint64_t)base, local, (uint64_t)image_size);
            if (kw != 0) { r.stage = "write_image_kernel"; r.last_error = (uint32_t)kw; return r; }
            st = STATUS_SUCCESS;
        } else {
            st = sys.NtWriteVirtualMemory(hProc, (PVOID)base, local, image_size, nullptr);
            if (!NT_SUCCESS(st)) {
                SIZE_T written = 0;
                if (WriteProcessMemory(hProc, (PVOID)base, local, image_size, &written) && written == image_size) st = STATUS_SUCCESS;
                else if (ac_driver_loaded()) {
                    int kw = ac_kernel_write(pid, (uint64_t)base, local, (uint64_t)image_size);
                    if (kw == 0) { use_kernel_transport = true; st = STATUS_SUCCESS; }
                    else { r.stage = "write_image"; r.last_error = (uint32_t)st; return r; }
                } else { r.stage = "write_image"; r.last_error = (uint32_t)st; return r; }
            }
        }
    }

    // Write extra blob
    if (extra_local_view) {
        memcpy(extra_local_view, extra_blob.data(), extra_blob.size());
        using PFN_Unmap2 = NTSTATUS(NTAPI*)(HANDLE, PVOID);
        auto pUnmap = (PFN_Unmap2)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
        if (pUnmap) pUnmap(GetCurrentProcess(), extra_local_view);
        extra_local_view = nullptr;
        if (hExtraSection) { CloseHandle(hExtraSection); hExtraSection = nullptr; }
    } else {
        if (use_kernel_transport) {
            int kw = ac_kernel_write(pid, (uint64_t)extra_base, extra_blob.data(), (uint64_t)extra_blob.size());
            if (kw != 0) { r.stage = "write_extra_kernel"; r.last_error = (uint32_t)kw; return r; }
        } else {
            st = sys.NtWriteVirtualMemory(hProc, (PVOID)extra_base, extra_blob.data(), extra_blob.size(), nullptr);
            if (!NT_SUCCESS(st)) {
                SIZE_T written = 0;
                if (WriteProcessMemory(hProc, (PVOID)extra_base, extra_blob.data(), extra_blob.size(), &written) && written == extra_blob.size()) { /* ok */ }
                else if (ac_driver_loaded()) {
                    int kw = ac_kernel_write(pid, (uint64_t)extra_base, extra_blob.data(), (uint64_t)extra_blob.size());
                    if (kw == 0) use_kernel_transport = true;
                    else { r.stage = "write_extra"; r.last_error = (uint32_t)st; return r; }
                } else { r.stage = "write_extra"; r.last_error = (uint32_t)st; return r; }
            }
        }
    }

    // Set protections per section
    auto protect_one = [&](uint64_t addr, uint64_t sz, ULONG prot) -> bool {
        if (use_kernel_transport) { uint32_t oldp = 0; return ac_kernel_protect(pid, addr, sz, (uint32_t)prot, &oldp) == 0; }
        PVOID p = (PVOID)(uintptr_t)addr; SIZE_T s = (SIZE_T)sz; ULONG oldp = 0;
        NTSTATUS pst = sys.NtProtectVirtualMemory(hProc, &p, &s, prot, &oldp);
        if (NT_SUCCESS(pst)) return true;
        if (ac_driver_loaded()) {
            uint32_t oldp2 = 0;
            if (ac_kernel_protect(pid, addr, sz, (uint32_t)prot, &oldp2) == 0) { use_kernel_transport = true; return true; }
        }
        return false;
    };

    if (opt.adjust_protections) {
        // Re-read original section headers from file (local headers may be wiped)
        auto* fsec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (!fsec[i].VirtualAddress || !fsec[i].Misc.VirtualSize) continue;
            uint64_t sec_addr = (uint64_t)base + fsec[i].VirtualAddress;
            uint64_t sec_size = fsec[i].Misc.VirtualSize;
            ULONG prot = section_protect(fsec[i].Characteristics);
            if (prot == PAGE_NOACCESS) prot = PAGE_READWRITE;
            (void)protect_one(sec_addr, sec_size, prot); // non-fatal
        }
        // Make extra (stub+ctx) RX
        (void)protect_one((uint64_t)extra_base, (uint64_t)extra_sz, PAGE_EXECUTE_READ);
    } else {
        (void)protect_one((uint64_t)base, (uint64_t)image_size, PAGE_EXECUTE_READWRITE);
        (void)protect_one((uint64_t)extra_base, (uint64_t)extra_sz, PAGE_EXECUTE_READWRITE);
    }

    // Flush icache (ntdll export; not a sensitive detection vector)
    using FnFlush = NTSTATUS(NTAPI*)(HANDLE, PVOID, ULONG);
    auto ntdll = GetModuleHandleA("ntdll.dll");
    auto pFlush = ntdll ? (FnFlush)GetProcAddress(ntdll, "NtFlushInstructionCache") : nullptr;
    if (pFlush) {
        pFlush(hProc, (PVOID)base, (ULONG)image_size);
        pFlush(hProc, (PVOID)extra_base, (ULONG)extra_sz);
    }

    // Create remote thread to execute stub(ctx)
    HANDLE hThread = nullptr;
    if (use_kernel_transport) {
        int kt = ac_kernel_create_thread(pid, (uint64_t)remote_stub, (uint64_t)remote_ctx);
        if (kt != 0) { r.stage = "create_thread_kernel"; r.last_error = (uint32_t)kt; return r; }
        r.ok = true;
        r.remote_base = base;
        r.remote_entry = (uintptr_t)ctx.DllMain;
        r.stage = "ok";
        // kernel thread runs async; no local handle to wait on
        std::printf("[+] kernel thread created (stub=0x%llx ctx=0x%llx)\n",
            (unsigned long long)remote_stub, (unsigned long long)remote_ctx);
        return r;
    }
    st = sys.NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, nullptr, hProc,
        (PVOID)remote_stub, (PVOID)remote_ctx, 0 /*CreateFlags: run immediately*/, 0, 0, 0, nullptr);
    if (!NT_SUCCESS(st) || !hThread) { r.stage = "create_thread"; r.last_error = (uint32_t)st; return r; }

    // Wait for remote stub to finish (handle is local; WaitForSingleObject is fine)
    DWORD wait_ms = opt.timeout_ms ? opt.timeout_ms : 10000;
    DWORD wr = WaitForSingleObject(hThread, wait_ms);
    if (wr == WAIT_TIMEOUT) {
        CloseHandle(hThread);
        r.stage = "remote_stub_timeout";
        r.last_error = wr;
        // best-effort cleanup
        SIZE_T free_sz = 0;
        PVOID pctx = (PVOID)remote_ctx;      sys.NtFreeVirtualMemory(hProc, &pctx, &free_sz, MEM_RELEASE);
        free_sz = 0; PVOID pstub = (PVOID)remote_stub; sys.NtFreeVirtualMemory(hProc, &pstub, &free_sz, MEM_RELEASE);
        free_sz = 0; PVOID pimg = remote;      sys.NtFreeVirtualMemory(hProc, &pimg, &free_sz, MEM_RELEASE);
        free_sz = 0; PVOID pextra = extra_remote; sys.NtFreeVirtualMemory(hProc, &pextra, &free_sz, MEM_RELEASE);
        return r;
    }
    CloseHandle(hThread);

    // Read back context for diagnostics
    RemoteMapContext ctx_back{};
    sys.NtReadVirtualMemory(hProc, (PVOID)remote_ctx, &ctx_back, sizeof(ctx_back), nullptr);

    r.ok = NT_SUCCESS(st);
    r.remote_base = base;
    r.remote_entry = (uintptr_t)ctx.DllMain;
    r.stage = r.ok ? "ok" : "wait_timeout";
    r.last_error = (uint32_t)ctx_back.dllmain_status;
    return r;
}

} // namespace stealth








