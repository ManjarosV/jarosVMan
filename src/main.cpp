#include "manual_map.hpp"
#include "ac_bypass.h"
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <vector>
#include <random>
#include <thread>
#include <chrono>

static void usage() {
    std::cout <<
        "jarosVMan (manual-map, direct-syscall)\n"
        "  --dll <path>                 DLL to map\n"
        "  --pid <pid>                  Target PID\n"
        "  --name <process.exe>         Target process name\n"
        "  --launch <exe>               Launch game then inject\n"
        "  --args <cmdline>             Launch arguments\n"
        "  --workdir <dir>              Launch working directory\n"
        "  --wait-module <name.dll>     Wait until module loaded (default: UnityPlayer.dll)\n"
        "  --inject-delay <ms>          Extra delay after ready (default: 4000)\n"
        "  --timeout <ms>               Stub wait timeout (default: 10000)\n"
        "  --no-wipe-headers\n"
        "  --no-scrub-sections\n"
        "  --no-seh\n"
        "  --no-tls\n"
        "  --random-base\n";
}

static std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return std::wstring(s.begin(), s.end());
    std::wstring out(n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
    return out;
}

static std::string narrow(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        std::string out;
        out.reserve(s.size());
        for (wchar_t wc : s) out.push_back((wc >= 0x20 && wc < 0x7f) ? (char)wc : '?');
        return out;
    }
    std::string out(n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, out.data(), n, nullptr, nullptr);
    return out;
}

static bool file_exists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static uint32_t pid_by_name(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    uint32_t pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool process_alive(uint32_t pid) {
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return false;
    DWORD r = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return r == WAIT_TIMEOUT;
}

static bool module_loaded(uint32_t pid, const std::wstring& mod_name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, mod_name.c_str()) == 0) { found = true; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static uint32_t jitter_ms(uint32_t base) {
    std::random_device rd;
    std::mt19937 gen(rd());
    uint32_t span = base / 4;
    if (span < 200) span = 200;
    std::uniform_int_distribution<uint32_t> dist(0, span);
    return base + dist(gen);
}

static uint32_t launch_process(const std::wstring& exe, const std::wstring& args, const std::wstring& workdir) {
    std::wstring cmd = L"\"" + exe + L"\"";
    if (!args.empty()) { cmd += L" "; cmd += args; }
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');

    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring wd = workdir;
    BOOL ok = CreateProcessW(
        exe.c_str(),
        buf.data(),
        nullptr, nullptr, FALSE,
        CREATE_NEW_CONSOLE,
        nullptr,
        wd.empty() ? nullptr : wd.c_str(),
        &si, &pi);
    if (!ok) return 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return pi.dwProcessId;
}

static std::wstring dirname_of(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    if (p == std::wstring::npos) return L"";
    return path.substr(0, p);
}

int wmain(int argc, wchar_t** argv) {
    std::wstring dll_path;
    std::wstring process_name;
    std::wstring launch_exe;
    std::wstring launch_args;
    std::wstring workdir;
    std::wstring wait_module = L"UnityPlayer.dll";
    uint32_t pid = 0;
    uint32_t inject_delay_ms = 4000;
    stealth::MapOptions opt;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> std::wstring { return (i + 1 < argc) ? argv[++i] : L""; };
        if (a == L"--dll") dll_path = next();
        else if (a == L"--pid") pid = (uint32_t)wcstoul(next().c_str(), nullptr, 10);
        else if (a == L"--name") process_name = next();
        else if (a == L"--launch") launch_exe = next();
        else if (a == L"--args") launch_args = next();
        else if (a == L"--workdir") workdir = next();
        else if (a == L"--wait-module") wait_module = next();
        else if (a == L"--inject-delay") inject_delay_ms = (uint32_t)wcstoul(next().c_str(), nullptr, 10);
        else if (a == L"--timeout") opt.timeout_ms = (uint32_t)wcstoul(next().c_str(), nullptr, 10);
        else if (a == L"--no-wipe-headers") opt.clear_pe_header = false;
        else if (a == L"--no-scrub-sections") opt.scrub_section_names = false;
        else if (a == L"--no-seh") opt.register_seh = false;
        else if (a == L"--no-tls") opt.call_tls = false;
        else if (a == L"--random-base") opt.randomize_base = true;
        else if (a == L"--help" || a == L"-h") { usage(); return 0; }
        else { std::wcerr << L"[!] Unknown arg: " << a << L"\n"; usage(); return 2; }
    }

    if (dll_path.empty() || (pid == 0 && process_name.empty() && launch_exe.empty())) {
        usage();
        return 2;
    }

    if (!file_exists(dll_path)) {
        std::wcerr << L"[!] DLL not found: " << dll_path << L"\n";
        return 2;
    }

    std::cout << "[*] jarosVMan manual mapper\n";
    std::cout << "[*] DLL: " << narrow(dll_path) << "\n";

    if (!launch_exe.empty()) {
        if (workdir.empty()) workdir = dirname_of(launch_exe);
        std::cout << "[*] Launching: " << narrow(launch_exe) << "\n";
        pid = launch_process(launch_exe, launch_args, workdir);
        if (!pid) {
            std::cerr << "[!] CreateProcess failed. GLE=" << GetLastError() << "\n";
            return 1;
        }
        std::cout << "[*] Launched PID: " << pid << "\n";

        // wait for process to appear alive
        std::cout << "[*] Waiting for process to stabilize...\n";
        for (int i = 0; i < 120; ++i) {
            if (!process_alive(pid)) {
                std::cerr << "[!] Process exited early\n";
                return 1;
            }
            Sleep(500);
            if (module_loaded(pid, wait_module)) break;
            if (i % 10 == 0) std::cout << "[*] waiting for " << narrow(wait_module) << "...\n";
        }

        if (!module_loaded(pid, wait_module)) {
            std::cerr << "[!] Timeout waiting for module: " << narrow(wait_module) << "\n";
            std::cerr << "[!] Proceeding anyway (process may use different module layout)\n";
        } else {
            std::cout << "[+] " << narrow(wait_module) << " loaded\n";
        }

        uint32_t delay = jitter_ms(inject_delay_ms);
        std::cout << "[*] Inject delay: " << delay << " ms\n";
        Sleep(delay);
    } else if (pid == 0) {
        std::cout << "[*] Waiting for process: " << narrow(process_name) << "\n";
        for (int i = 0; i < 120 && pid == 0; ++i) {
            pid = pid_by_name(process_name);
            if (pid) break;
            Sleep(1000);
        }
        if (!pid) { std::cerr << "[!] Process not found\n"; return 1; }
        std::cout << "[*] Found PID: " << pid << "\n";
        if (!wait_module.empty()) {
            for (int i = 0; i < 60; ++i) {
                if (module_loaded(pid, wait_module)) break;
                Sleep(500);
            }
        }
        Sleep(jitter_ms(inject_delay_ms));
    }

    std::cout << "[*] Target PID: " << pid << "\n";

    stealth::ManualMapper mapper;
    if (!mapper.sys_ready) {
        std::cerr << "[!] Syscall initialization failed. Check ntdll export resolution.\n";
        mapper.sys.report();
        return 1;
    }
    mapper.sys.report();

    std::cout << "[*] Loading driver (iqvw64e) for HoYoKProtect bypass...\n";
    if (ac_driver_load() != 0) {
        std::cerr << "[!] Driver load failed. Run as Administrator and ensure HVCI/Memory Integrity is OFF.\n";
        return 1;
    }

    uint8_t old_protection = 0;
    bool stripped = (ac_strip_protection(pid, &old_protection) == 0);
    if (!stripped) {
        std::cerr << "[!] Protection strip failed; attempting map anyway...\n";
    }

    stealth::MapResult r = mapper.map_dll_into_pid(pid, dll_path, opt);

    if (stripped) ac_restore_protection(pid, old_protection);
    ac_driver_unload();

    if (r.ok) {
        std::cout << "[+] Mapped OK\n";
        std::cout << "[+] Remote base:  0x" << std::hex << r.remote_base << std::dec << "\n";
        std::cout << "[+] DllMain ret:  0x" << std::hex << r.last_error << std::dec << "\n";
        return 0;
    } else {
        std::cerr << "[-] Map failed at stage: " << r.stage << "\n";
        std::cerr << "[-] Status/err: 0x" << std::hex << r.last_error << std::dec << "\n";
        return 1;
    }
}
