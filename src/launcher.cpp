#include "manual_map.hpp"
#include "ac_bypass.h"
#include "early_attach.hpp"
#include "early_suspend_inject.hpp"
#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <iostream>
#include <string>
#include <vector>
#include <random>
#include <filesystem>
#include <fstream>

#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

namespace fs = std::filesystem;

static HANDLE g_con = GetStdHandle(STD_OUTPUT_HANDLE);
static WORD g_def_attr = 7;
static void init_console_style() {
    g_con = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (GetConsoleScreenBufferInfo(g_con, &csbi)) g_def_attr = csbi.wAttributes;
    SetConsoleOutputCP(CP_UTF8);
}
enum Color { C_DEF=0, C_PURPLE=1, C_PURPLE_B=2, C_CYAN=3, C_GREEN=4, C_RED=5, C_YELLOW=6, C_WHITE=7, C_DIM=8 };
static void set_color(Color c) {
    WORD a = g_def_attr;
    switch (c) {
        case C_PURPLE:   a = FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY; break;
        case C_PURPLE_B: a = FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY | BACKGROUND_INTENSITY; break;
        case C_CYAN:     a = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; break;
        case C_GREEN:    a = FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
        case C_RED:      a = FOREGROUND_RED | FOREGROUND_INTENSITY; break;
        case C_YELLOW:   a = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
        case C_WHITE:    a = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; break;
        case C_DIM:      a = FOREGROUND_INTENSITY; break;
        default:         a = g_def_attr; break;
    }
    SetConsoleTextAttribute(g_con, a);
}
static void banner() {
    set_color(C_PURPLE);
    std::cout << "\n";
    std::cout << "  ==========================================\n";
    std::cout << "       _                      __     __ __  __             \n";
    std::cout << "      (_) __ _ _ __ ___  ___  \\ \\   / /|  \\/  | __ _ _ __  \n";
    std::cout << "      | |/ _ | '__/ _ \\/ __|  \\ \\ / / | |\\/| |/ _ | '_ \\ \n";
    std::cout << "      | | (_| | | | (_) \\__ \\   \\ V /  | |  | | (_| | | | |\n";
    std::cout << "     _/ |\\__,_|_|  \\___/|___/    \\_/   |_|  |_|\\__,_|_| |_|\n";
    std::cout << "    |__/                                                   \n";
    std::cout << "  ==========================================\n";
    set_color(C_CYAN);
    std::cout << "              criado por ManjarosV\n";
    set_color(C_DIM);
    std::cout << "  ------------------------------------------\n\n";
    set_color(C_DEF);
}

static std::string narrow(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        std::string out; out.reserve(s.size());
        for (wchar_t wc : s) out.push_back((wc >= 0x20 && wc < 0x7f) ? (char)wc : '?');
        return out;
    }
    std::string out(n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, out.data(), n, nullptr, nullptr);
    return out;
}

static std::wstring to_w(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return std::wstring(s.begin(), s.end());
    std::wstring out(n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
    return out;
}

static bool file_exists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    fs::path p(buf);
    return p.parent_path().wstring();
}

static std::wstring config_path() {
    wchar_t appdata[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appdata))) {
        fs::path dir = fs::path(appdata) / L"jarosVMan";
        std::error_code ec;
        fs::create_directories(dir, ec);
        fs::path cfg = dir / L"launcher_config.txt";
        if (fs::exists(cfg)) return cfg.wstring();
        // migra config antiga (jarosVMan) se existir
        fs::path old = fs::path(appdata) / L"jarosVMan" / L"launcher_config.txt";
        if (fs::exists(old)) {
            std::error_code ec2;
            fs::copy_file(old, cfg, fs::copy_options::overwrite_existing, ec2);
            if (!ec2) return cfg.wstring();
            return old.wstring();
        }
        return cfg.wstring();
    }
    return (fs::path(exe_dir()) / L"launcher_config.txt").wstring();
}

static void load_config(std::wstring& game_exe, std::wstring& dll_path) {
    std::ifstream in(fs::path(config_path()), std::ios::binary);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("game=", 0) == 0) {
            std::wstring v = to_w(line.substr(5));
            if (!v.empty() && file_exists(v)) game_exe = v;
        } else if (line.rfind("dll=", 0) == 0) {
            std::wstring v = to_w(line.substr(4));
            if (!v.empty() && file_exists(v)) dll_path = v;
        }
    }
}

static void save_config(const std::wstring& game_exe, const std::wstring& dll_path) {
    std::ofstream out(fs::path(config_path()), std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << "game=" << narrow(game_exe) << "\n";
    out << "dll=" << narrow(dll_path) << "\n";
}

static std::wstring pick_open_file(const wchar_t* title, const wchar_t* filter, const wchar_t* defExt, const std::wstring& initialDir) {
    wchar_t fileBuf[MAX_PATH] = {};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetConsoleWindow();
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = title;
    ofn.lpstrDefExt = defExt;
    ofn.lpstrInitialDir = initialDir.empty() ? nullptr : initialDir.c_str();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) return std::wstring(fileBuf);
    return L"";
}

static uint32_t pid_by_name(const std::wstring& name) {
    uint32_t pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool process_alive(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!h) return false;
    DWORD code = 0;
    bool alive = (GetExitCodeProcess(h, &code) && code == STILL_ACTIVE);
    CloseHandle(h);
    return alive;
}

static DWORD process_exit_code(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0xFFFFFFFF;
    DWORD code = 0;
    GetExitCodeProcess(h, &code);
    CloseHandle(h);
    return code;
}

static bool module_loaded(uint32_t pid, const std::wstring& mod) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    bool ok = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, mod.c_str()) == 0) { ok = true; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return ok;
}

static void sleep_jitter(std::mt19937& rng, int lo, int hi) {
    std::uniform_int_distribution<int> d(lo, hi);
    Sleep((DWORD)d(rng));
}

static void pause_exit(int code) {
    set_color(C_DIM);
    std::cout << "\n  Pressione ENTER para sair...\n";
    set_color(C_DEF);
    std::cin.clear();
    std::string line;
    std::getline(std::cin, line);
    ExitProcess((UINT)code);
}

static std::wstring find_hoyoplay() {
    const wchar_t* candidates[] = {
        L"D:\\Jogos\\PC\\HoYoPlay\\launcher.exe",
        L"C:\\Program Files\\HoYoPlay\\launcher.exe",
        L"C:\\HoYoPlay\\launcher.exe",
    };
    for (auto c : candidates) if (file_exists(c)) return c;
    return L"";
}

static std::wstring arg_value(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i + 1 < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return argv[i + 1];
    return L"";
}
static bool arg_has(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return true;
    return false;
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleTitleW(L"jarosVMan - criado por ManjarosV");
    init_console_style();
    banner();

    std::wstring base = exe_dir();
    std::wstring dll;
    std::wstring game_exe = L"D:\\Jogos\\PC\\HoYoPlay\\games\\Genshin Impact game\\GenshinImpact.exe";
    std::wstring game_dir = L"D:\\Jogos\\PC\\HoYoPlay\\games\\Genshin Impact game";
    std::wstring hoyo = find_hoyoplay();
    std::wstring proc_name = L"GenshinImpact.exe";

    std::wstring dll_ov = arg_value(argc, argv, L"--dll");
    std::wstring game_ov = arg_value(argc, argv, L"--game");
    bool no_launch = arg_has(argc, argv, L"--no-launch");
    bool no_bypass = arg_has(argc, argv, L"--no-bypass");
    bool launch_game_direct = arg_has(argc, argv, L"--direct");
    bool early = arg_has(argc, argv, L"--early");
    bool suspend_inject = arg_has(argc, argv, L"--suspend") || (!early && !no_launch);
    bool reset_cfg = arg_has(argc, argv, L"--reset") || arg_has(argc, argv, L"--reset-config");
    bool pick_dll  = arg_has(argc, argv, L"--pick-dll") || arg_has(argc, argv, L"--change-dll");
    bool pick_game = arg_has(argc, argv, L"--pick-game") || arg_has(argc, argv, L"--change-game");
    bool interactive = (argc <= 1); // duplo clique = menu interativo

    // arg posicional: primeiro .exe = game, primeiro .dll = payload
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a.empty() || a[0] == L'-' || a[0] == L'/') continue;
        if (_wcsicmp(a.c_str(), L"--dll") == 0 || _wcsicmp(a.c_str(), L"--game") == 0 || _wcsicmp(a.c_str(), L"--retry") == 0) { ++i; continue; }
        auto ext = fs::path(a).extension().wstring();
        if (dll_ov.empty() && _wcsicmp(ext.c_str(), L".dll") == 0) { dll_ov = a; continue; }
        if (game_ov.empty() && _wcsicmp(ext.c_str(), L".exe") == 0) { game_ov = a; continue; }
    }

    if (!game_ov.empty()) { game_exe = game_ov; game_dir = fs::path(game_exe).parent_path().wstring(); }
    if (!dll_ov.empty()) dll = dll_ov;

    // carrega config salvo (uma vez por PC)
    std::wstring cfg_game, cfg_dll;
    if (!reset_cfg) load_config(cfg_game, cfg_dll);
    if (game_ov.empty() && !cfg_game.empty()) { game_exe = cfg_game; game_dir = fs::path(game_exe).parent_path().wstring(); }
    if (dll_ov.empty() && !cfg_dll.empty()) dll = cfg_dll;

    // menu interativo (duplo clique / sem args)
    if (interactive && !reset_cfg) {
        bool has_saved = (!dll.empty() && file_exists(dll) && !game_exe.empty() && file_exists(game_exe));
        if (has_saved) {
            set_color(C_PURPLE);
            std::cout << "  [ CONFIG SALVA ]\n";
            set_color(C_DIM);
            std::cout << "  DLL : "; set_color(C_WHITE); std::cout << narrow(dll) << "\n";
            set_color(C_DIM);
            std::cout << "  EXE : "; set_color(C_WHITE); std::cout << narrow(game_exe) << "\n\n";
            set_color(C_GREEN);  std::cout << "  [ENTER] "; set_color(C_WHITE); std::cout << "Injetar agora (usar salvos)\n";
            set_color(C_CYAN);   std::cout << "  [1]     "; set_color(C_WHITE); std::cout << "Trocar DLL          (abre seletor)\n";
            set_color(C_CYAN);   std::cout << "  [2]     "; set_color(C_WHITE); std::cout << "Trocar EXE do jogo  (abre seletor)\n";
            set_color(C_CYAN);   std::cout << "  [3]     "; set_color(C_WHITE); std::cout << "Trocar DLL e EXE\n";
            set_color(C_RED);    std::cout << "  [4]     "; set_color(C_WHITE); std::cout << "Resetar tudo\n\n";
            set_color(C_PURPLE); std::cout << "  Escolha: ";
            set_color(C_YELLOW);
            std::cout.flush();
            std::string choice;
            std::getline(std::cin, choice);
            set_color(C_DEF);
            while (!choice.empty() && (choice.back()=='\r'||choice.back()=='\n'||choice.back()==' ')) choice.pop_back();
            if (choice.empty()) {
                set_color(C_GREEN); std::cout << "  [*] Injetando com salvos.\n"; set_color(C_DEF);
            } else {
                char c = (char)tolower((unsigned char)choice[0]);
                if (c == '1' || c == 'd') { pick_dll = true; }
                else if (c == '2' || c == 'g' || c == 'e') { pick_game = true; }
                else if (c == '3') { pick_dll = true; pick_game = true; }
                else if (c == '4' || c == 'r') { reset_cfg = true; dll.clear(); game_exe.clear(); }
                else { set_color(C_GREEN); std::cout << "  [*] Injetando com salvos.\n"; set_color(C_DEF); }
            }
        } else {
            set_color(C_YELLOW); std::cout << "  [*] Primeira configuracao: selecione o jogo e a DLL.\n"; set_color(C_DEF);
        }
    }

    // se ainda falta, abre seletor de arquivo (pagina de selecao do Windows)
    if (game_ov.empty() && (game_exe.empty() || !file_exists(game_exe) || reset_cfg || pick_game)) {
        set_color(C_CYAN); std::cout << "  [*] Selecione o .exe do jogo...\n"; set_color(C_DEF);
        std::wstring picked = pick_open_file(
            L"Selecione o .exe do jogo (GenshinImpact.exe)",
            L"Executavel do jogo (*.exe)\0*.exe\0Todos os arquivos (*.*)\0*.*\0",
            L"exe",
            game_dir.empty() ? base : game_dir);
        if (picked.empty()) { set_color(C_RED); std::cerr << "  [!] Nenhum .exe selecionado.\n"; set_color(C_DEF); pause_exit(1); }
        game_exe = picked;
        game_dir = fs::path(game_exe).parent_path().wstring();
    }
    if (dll_ov.empty() && (dll.empty() || !file_exists(dll) || reset_cfg || pick_dll)) {
        set_color(C_CYAN); std::cout << "  [*] Selecione a .dll para injetar...\n"; set_color(C_DEF);
        std::wstring init = base;
        if (!dll.empty() && file_exists(dll)) init = fs::path(dll).parent_path().wstring();
        else if (!cfg_dll.empty()) init = fs::path(cfg_dll).parent_path().wstring();
        std::wstring picked = pick_open_file(
            L"Selecione a .dll para injetar",
            L"Biblioteca DLL (*.dll)\0*.dll\0Todos os arquivos (*.*)\0*.*\0",
            L"dll",
            init);
        if (picked.empty()) { set_color(C_RED); std::cerr << "  [!] Nenhuma .dll selecionada.\n"; set_color(C_DEF); pause_exit(1); }
        dll = picked;
    }

    // salva para sempre (uma vez por PC) - se passar outra .dll/.exe por arg/drag, vira a nova salva
    if (!dll.empty() && file_exists(dll) && !game_exe.empty() && file_exists(game_exe)) {
        save_config(game_exe, dll);
    }

    set_color(C_PURPLE); std::cout << "  [*] jarosVMan\n"; set_color(C_DEF);
    set_color(C_DIM);    std::cout << "  [*] Config: " << narrow(config_path()) << "\n"; set_color(C_DEF);
    set_color(C_GREEN);  std::cout << "  [+] DLL:  " << narrow(dll) << "\n"; set_color(C_DEF);
    set_color(C_GREEN);  std::cout << "  [+] Game: " << narrow(game_exe) << "\n"; set_color(C_DEF);

    if (!hoyo.empty()) { set_color(C_DIM); std::cout << "  [+] HoYoPlay: " << narrow(hoyo) << "\n"; set_color(C_DEF); }

    if (dll.empty() || !file_exists(dll)) { set_color(C_RED); std::cerr << "  [!] DLL nao encontrada: " << narrow(dll) << "\n"; set_color(C_DEF); pause_exit(1); }
    if (!file_exists(game_exe)) { set_color(C_RED); std::cerr << "  [!] Game exe nao encontrado: " << narrow(game_exe) << "\n"; set_color(C_DEF); pause_exit(1); }

    if (!no_bypass) {
        set_color(C_YELLOW); std::cout << "  [*] AC bypass (driver/service cleanup)...\n"; set_color(C_DEF);
        ac_driver_unload();
    }

    if (suspend_inject) {
        if (no_launch) {
            set_color(C_RED); std::cerr << "  [!] --suspend nao combina com --no-launch.\n"; set_color(C_DEF);
            pause_exit(1);
        }
        std::wstring launch_exe = game_exe;
        set_color(C_PURPLE); std::cout << "  [*] Modo suspend (CreateProcessW SUSPENDED + LoadLibraryW + ResumeThread)\n"; set_color(C_DEF);
        set_color(C_DIM); std::cout << "  [*] EXE: " << narrow(launch_exe) << "\n"; set_color(C_DEF);
        DWORD injected_pid = 0;
        if (early_suspend::spawn_suspended_and_inject(launch_exe, game_dir, dll, &injected_pid)) {
            set_color(C_GREEN); std::cout << "  [+] Injetado (suspended->resumed) pid=" << injected_pid << "\n"; set_color(C_DEF);
            set_color(C_DIM); std::cout << "  [*] Monitorando...\n"; set_color(C_DEF);
            for (int i = 0; i < 300 && process_alive(injected_pid); ++i) {
                Sleep(1000);
                if (i % 10 == 0) { set_color(C_DIM); std::cout << "  [*] jogo vivo (pid=" << injected_pid << ")...\n"; set_color(C_DEF); }
            }
            if (!process_alive(injected_pid)) {
                DWORD ec = process_exit_code(injected_pid);
                std::cerr << "[!] Processo encerrou. ExitCode=0x" << std::hex << ec << std::dec << " (" << (int)ec << ")\n";
                pause_exit(1);
            }
            set_color(C_GREEN); std::cout << "  [+] Processo vivo.\n"; set_color(C_DEF);
            pause_exit(0);
        } else {
            set_color(C_RED); std::cerr << "  [-] Falha no inject suspend\n"; set_color(C_DEF);
            pause_exit(1);
        }
    }

    std::mt19937 rng{ std::random_device{}() };

    uint32_t pid = pid_by_name(proc_name);
    if (pid) {
        std::cout << "[+] Jogo ja rodando (PID " << pid << "). Vou injetar nesse processo.\n";
    } else if (no_launch) {
        std::cout << "[*] --no-launch: aguardando " << narrow(proc_name) << " aparecer...\n";
        for (;;) {
            pid = pid_by_name(proc_name);
            if (pid) break;
            Sleep(1000);
        }
    } else {
        if (launch_game_direct) {
            std::cout << "[*] Abrindo jogo direto: " << narrow(game_exe) << "\n";
            HINSTANCE hr = ShellExecuteW(nullptr, L"open", game_exe.c_str(), nullptr, game_dir.c_str(), SW_SHOW);
            if ((INT_PTR)hr <= 32) {
                std::cerr << "[!] ShellExecute falhou (" << (INT_PTR)hr << ").\n";
                pause_exit(1);
            }
        } else {
            if (hoyo.empty()) {
                std::cerr << "[!] Nao encontrei HoYoPlay. Use --direct.\n";
                pause_exit(1);
            }
            std::cout << "[*] Abrindo HoYoPlay: " << narrow(hoyo) << "\n";
            HINSTANCE hr = ShellExecuteW(nullptr, L"open", hoyo.c_str(), nullptr, fs::path(hoyo).parent_path().c_str(), SW_SHOW);
            if ((INT_PTR)hr <= 32) {
                std::cerr << "[!] ShellExecute falhou (" << (INT_PTR)hr << ").\n";
                pause_exit(1);
            }
            std::cout << "[*] Clique em INICIAR no HoYoPlay. Aguardando " << narrow(proc_name) << "...\n";
        }
        for (;;) {
            pid = pid_by_name(proc_name);
            if (pid) break;
            Sleep(1000);
        }
        std::cout << "[+] Jogo detectado (PID " << pid << ")\n";
    }

    std::cout << "[*] Aguardando modulos do jogo carregarem...\n";
    const wchar_t* needed[] = { L"UnityPlayer.dll", L"UserAssembly.dll" };
    bool ready = false;
    for (int i = 0; i < 120; ++i) {
        if (!process_alive(pid)) { std::cerr << "[!] Processo morreu durante espera.\n"; pause_exit(1); }
        bool all = true;
        for (auto m : needed) if (!module_loaded(pid, m)) { all = false; break; }
        if (all) { ready = true; break; }
        if (i % 10 == 0) std::cout << "[*]   ainda carregando... (" << i << "s)\n";
        Sleep(1000);
    }
    if (!ready) {
        std::cerr << "[!] Timeout esperando modulos (UnityPlayer/UserAssembly).\n";
        pause_exit(1);
    }
    std::cout << "[+] Modulos prontos.\n";

    {
        std::uniform_int_distribution<int> jdist(1200, 2500);
        int pre_delay = jdist(rng);
        std::cout << "[*] Aguardando " << pre_delay << "ms antes da injecao...\n";
        Sleep((DWORD)pre_delay);
        if (!process_alive(pid)) {
            DWORD ec = process_exit_code(pid);
            std::cerr << "[!] Processo morreu durante espera. ExitCode=0x" << std::hex << ec << std::dec << "\n";
            pause_exit(1);
        }
    }

    stealth::ManualMapper mapper;
    if (!mapper.sys_ready) {
        std::cerr << "[!] Falha ao inicializar syscalls.\n";
        pause_exit(1);
    }

    stealth::MapOptions opt{};
    opt.wipe_headers = true;
    opt.scrub_section_names = true;
    opt.clear_pe_header = true;
    opt.adjust_protections = true;
    opt.register_seh = true;
    opt.call_tls = true;
    opt.randomize_base = false;
    opt.timeout_ms = 15000;

    set_color(C_PURPLE); std::cout << "  [*] Injetando (manual map)...\n"; set_color(C_DEF);
    auto res = mapper.map_dll_into_pid(pid, dll, opt);
    if (res.ok) {
        set_color(C_GREEN); std::cout << "  [+] OK. RemoteBase=0x" << std::hex << res.remote_base << std::dec << "\n"; set_color(C_DEF);
        set_color(C_GREEN); std::cout << "  [*] Jogo rodando. Pode jogar.\n"; set_color(C_DEF);
        pause_exit(0);
    } else {
        set_color(C_RED); std::cerr << "  [-] Falhou: " << res.stage << " err=" << res.last_error << "\n"; set_color(C_DEF);
        pause_exit(1);
    }
    return 0;
}