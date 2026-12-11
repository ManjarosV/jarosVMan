#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <cstdio>
#include <cstdint>

namespace early_attach {

static inline DWORD find_pid(const wchar_t* exe) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static inline bool process_alive(DWORD pid) {
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD w = WaitForSingleObject(h, 0);
    DWORD ec = 0; GetExitCodeProcess(h, &ec);
    CloseHandle(h);
    return w == WAIT_TIMEOUT && ec == STILL_ACTIVE;
}

// Early LoadLibraryW injection: call as soon as PID appears (pre-AC window).
// Returns PID on success, 0 on failure.
static inline DWORD inject_loadlibrary_early(const wchar_t* exe, const std::wstring& dll_path,
                                             DWORD poll_ms = 50, DWORD timeout_ms = 60000,
                                             bool wait_for_process = true) {
    DWORD start = GetTickCount();
    DWORD pid = 0;
    while ((GetTickCount() - start) < timeout_ms) {
        pid = find_pid(exe);
        if (pid) break;
        if (!wait_for_process) return 0;
        Sleep(poll_ms);
    }
    if (!pid) {
        std::fprintf(stderr, "[early_attach] timeout waiting for %ls\n", exe);
        return 0;
    }
    std::fprintf(stderr, "[early_attach] pid=%lu (early attach)\n", pid);

    HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                               PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                               FALSE, pid);
    if (!hProc) {
        std::fprintf(stderr, "[early_attach] OpenProcess failed err=%lu\n", GetLastError());
        return 0;
    }

    size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::fprintf(stderr, "[early_attach] VirtualAllocEx failed err=%lu\n", GetLastError());
        CloseHandle(hProc);
        return 0;
    }
    if (!WriteProcessMemory(hProc, remote, dll_path.c_str(), bytes, nullptr)) {
        std::fprintf(stderr, "[early_attach] WPM failed err=%lu\n", GetLastError());
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 0;
    }

    auto k32 = GetModuleHandleW(L"kernel32.dll");
    auto llw = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
    HANDLE th = CreateRemoteThread(hProc, nullptr, 0, llw, remote, 0, nullptr);
    if (!th) {
        std::fprintf(stderr, "[early_attach] CreateRemoteThread failed err=%lu\n", GetLastError());
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 0;
    }
    WaitForSingleObject(th, 10000);
    DWORD exitCode = 0;
    GetExitCodeThread(th, &exitCode);
    CloseHandle(th);
    VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
    CloseHandle(hProc);

    std::fprintf(stderr, "[early_attach] LoadLibraryW remote ret=0x%lx (0=null/fail)\n", exitCode);
    return exitCode ? pid : 0;
}

} // namespace early_attach
