#pragma once
// manual_map.hpp - x64 manual mapper
// Maps a PE DLL into a remote process without LoadLibrary.
// Handles: sections, relocations, imports, delay imports, TLS callbacks,
// SEH registration (.pdata -> RtlAddFunctionTable), PE header wipe.

#include "syscalls.hpp"
#include <string>
#include <vector>
#include <fstream>
#include <cstdarg>

namespace stealth {

struct MapOptions {
    bool wipe_headers = true;
    bool scrub_section_names = true;
    bool clear_pe_header = true;      // zero full header page
    bool adjust_protections = true;   // set realistic section protections
    bool register_seh = true;         // RtlAddFunctionTable for .pdata
    bool call_tls = true;
    bool randomize_base = false;      // if true, don't prefer image base
    uint32_t timeout_ms = 10000;
};

struct MapResult {
    bool ok = false;
    uintptr_t remote_base = 0;
    uintptr_t remote_entry = 0;
    uint32_t last_error = 0;
    std::string stage;
};

struct ManualMapper {
    Syscalls sys;
    bool sys_ready = false;

    ManualMapper() {
        sys_ready = sys.init();
    }
    ~ManualMapper() = default;

    MapResult map_dll_into_pid(uint32_t pid, const std::wstring& dll_path, const MapOptions& opt);
    MapResult map_dll_into_process_name(const std::wstring& process_name, const std::wstring& dll_path, const MapOptions& opt);

private:
    static std::vector<uint8_t> read_file(const std::wstring& path);
    static uint32_t find_pid_by_name(const std::wstring& name);
};

} // namespace stealth
