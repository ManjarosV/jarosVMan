#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <cstdio>
#include <cstdint>

namespace early_suspend {

// Spawn process suspended, inject DLL via LoadLibraryW remote thread, then resume.
// Based on public early-inject pattern (create suspended -> inject -> resume) used for GI 7.x pre-AC window.
static inline bool spawn_suspended_and_inject(const std::wstring& exe_path,
                                              const std::wstring& work_dir,
                                              const std::wstring& dll_path,
                                              DWORD* out_pid = nullptr) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe_path + L"\"";

    // Some launchers expect RunAsInvoker; harmless for direct game exe.
    SetEnvironmentVariableW(L"__COMPAT_LAYER", L"RunAsInvoker");

    BOOL ok = CreateProcessW(
        exe_path.c_str(),
        cmd.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_SUSPENDED,
        nullptr,
        work_dir.empty() ? nullptr : work_dir.c_str(),
        &si,
        &pi);
    if (!ok) {
        std::fprintf(stderr, "[early_suspend] CreateProcessW failed err=%lu\n", GetLastError());
        return false;
    }
    if (out_pid) *out_pid = pi.dwProcessId;
    std::fprintf(stderr, "[early_suspend] spawned suspended pid=%lu\n", pi.dwProcessId);

    const size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(pi.hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::fprintf(stderr, "[early_suspend] VirtualAllocEx failed err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return false;
    }
    if (!WriteProcessMemory(pi.hProcess, remote, dll_path.c_str(), bytes, nullptr)) {
        std::fprintf(stderr, "[early_suspend] WriteProcessMemory failed err=%lu\n", GetLastError());
        VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return false;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto llw = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
    HANDLE th = CreateRemoteThread(pi.hProcess, nullptr, 0, llw, remote, 0, nullptr);
    if (!th) {
        std::fprintf(stderr, "[early_suspend] CreateRemoteThread failed err=%lu\n", GetLastError());
        VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return false;
    }

    WaitForSingleObject(th, 10000);
    DWORD exitCode = 0;
    GetExitCodeThread(th, &exitCode);
    CloseHandle(th);
    VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
    std::fprintf(stderr, "[early_suspend] LoadLibraryW ret=0x%lx\n", exitCode);

    if (!exitCode) {
        std::fprintf(stderr, "[early_suspend] DLL load failed in remote process\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return false;
    }

    DWORD prev = ResumeThread(pi.hThread);
    if (prev == (DWORD)-1) {
        std::fprintf(stderr, "[early_suspend] ResumeThread failed err=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return false;
    }

    std::fprintf(stderr, "[early_suspend] resumed (prev_suspend_count=%lu) pid=%lu\n", prev, pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

} // namespace early_suspend
