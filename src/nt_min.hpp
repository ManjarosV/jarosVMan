#pragma once
// nt.hpp - minimal NT definitions for user-mode manual mapper (x64)
// No WDK dependency. Only ntdll-facing types used by direct syscalls / mapper.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstddef>

#pragma comment(lib, "ntdll.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

typedef enum _SECTION_INHERIT {
    ViewShare = 1,
    ViewUnmap = 2
} SECTION_INHERIT;

using PFN_NtCreateSection = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID /*POBJECT_ATTRIBUTES*/, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
using PFN_NtMapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, DWORD /*SECTION_INHERIT*/, ULONG, ULONG);
using PFN_NtUnmapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, PVOID);

static inline NTSTATUS CallNtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    auto p = (PFN_NtCreateSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateSection");
    if (!p) return STATUS_NOT_SUPPORTED;
    return p(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);
}
static inline NTSTATUS CallNtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, DWORD InheritDisposition, ULONG AllocationType, ULONG Win32Protect) {
    auto p = (PFN_NtMapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
    if (!p) return STATUS_NOT_SUPPORTED;
    return p(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);
}
static inline NTSTATUS CallNtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    auto p = (PFN_NtUnmapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
    if (!p) return STATUS_NOT_SUPPORTED;
    return p(ProcessHandle, BaseAddress);
}

// NtCreateThreadEx flags / access bits not always in mingw headers
#ifndef THREAD_ALL_ACCESS
#define THREAD_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF)
#endif

// CLIENT_ID comes from <winternl.h>. Ensure pointer typedef exists.
#ifndef PCLIENT_ID
typedef CLIENT_ID* PCLIENT_ID;
#endif
typedef CLIENT_ID CLIENT_ID_FULL;

typedef struct _OBJECT_ATTRIBUTES64 {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES64, *POBJECT_ATTRIBUTES64;

#ifndef InitializeObjectAttributes
#define InitializeObjectAttributes(p, n, a, r, s) { \
    (p)->Length = sizeof(OBJECT_ATTRIBUTES);          \
    (p)->RootDirectory = (r);                         \
    (p)->Attributes = (a);                            \
    (p)->ObjectName = (n);                            \
    (p)->SecurityDescriptor = (s);                    \
    (p)->SecurityQualityOfService = NULL;             \
}
#endif

// PEB/LDR walk helpers (for resolving ntdll without GetModuleHandle)
typedef struct _PEB_LDR_DATA_FULL {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA_FULL, *PPEB_LDR_DATA_FULL;

typedef struct _LDR_DATA_TABLE_ENTRY_FULL {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY_FULL, *PLDR_DATA_TABLE_ENTRY_FULL;

static inline PPEB get_peb() {
#if defined(_M_X64)
    return (PPEB)__readgsqword(0x60);
#else
    return (PPEB)__readfsdword(0x30);
#endif
}

// Case-insensitive wide string compare for ASCII-range module names
static inline bool wname_eq_ascii(const wchar_t* a, const wchar_t* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        wchar_t ca = *a;
        wchar_t cb = *b;
        if (ca >= L'A' && ca <= L'Z') ca = (wchar_t)(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = (wchar_t)(cb - L'A' + L'a');
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

static inline void* get_module_base_by_name(const wchar_t* name) {
    PPEB peb = get_peb();
    if (!peb || !peb->Ldr) return nullptr;
    auto* ldr = (PEB_LDR_DATA_FULL*)peb->Ldr;
    auto* head = &ldr->InLoadOrderModuleList;
    for (auto* cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        auto* entry = (LDR_DATA_TABLE_ENTRY_FULL*)cur;
        if (entry->BaseDllName.Buffer && wname_eq_ascii(entry->BaseDllName.Buffer, name)) {
            return entry->DllBase;
        }
    }
    return nullptr;
}

static inline void* get_export(void* module_base, const char* name) {
    if (!module_base || !name) return nullptr;
    auto* base = (uint8_t*)module_base;
    auto* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto* nt = (IMAGE_NT_HEADERS*) (base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    auto& exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exp_dir.VirtualAddress || !exp_dir.Size) return nullptr;
    auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + exp_dir.VirtualAddress);
    auto* names = (DWORD*)(base + exp->AddressOfNames);
    auto* ords = (WORD*)(base + exp->AddressOfNameOrdinals);
    auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* n = (const char*)(base + names[i]);
        if (!n) continue;
        // simple strcmp
        const char* p = n;
        const char* q = name;
        while (*p && *q && *p == *q) { ++p; ++q; }
        if (*p == 0 && *q == 0) {
            WORD ord = ords[i];
            DWORD rva = funcs[ord];
            // Forwarder check: RVA inside export directory range
            if (rva >= exp_dir.VirtualAddress && rva < exp_dir.VirtualAddress + exp_dir.Size) {
                return nullptr; // forwarded export not supported in this minimal resolver
            }
            return (void*)(base + rva);
        }
    }
    return nullptr;
}
