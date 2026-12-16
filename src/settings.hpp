// ByTrader — settings.hpp: install-home recognition + settings.ini.
//
// The install-home law (session-47): ByTrader is "at home" when the exe
// sits directly inside <install-root>/ByTrader (folder name matched
// case-insensitively). Install roots are the 64-bit Program Files locations
// on Windows (%ProgramFiles%, %ProgramW6432% — deliberately NOT
// ProgramFiles(x86): the tool is 64-bit only) and /opt or /usr/local on
// Linux. Only an exe at home auto-generates settings.ini next to itself;
// portable copies never write one (but a hand-made settings.ini is always
// read, wherever the exe lives).
//
// settings.ini keys (all optional, one per line, "key = value"):
//   force           — content matching opt-in (see auto.cpp)
//   compress        — default compression for created patches
//   results_folder  — where created patches go without an explicit result
// Values: on/off (1/0/true/false/yes/no also accepted). Empty lines and
// # or ; comments are ignored.
#pragma once
#include "util.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <string>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <limits.h>
#include <unistd.h>
#endif

namespace byt {

struct Settings {
    bool force = false;          // content matching opt-in
    bool compress = false;       // default payload compression on create
    std::string results_folder;  // default output folder ("" = next to base)
    bool have_file = false;      // a settings.ini existed and was parsed
};

// absolute path of the running executable ("" when it cannot be resolved)
inline std::string exe_path() {
#if defined(_WIN32)
    wchar_t buf[MAX_PATH + 2] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring w(buf, size_t(n));
        // narrow without extra dependencies: the CLI is ANSI/UTF-8 paths
        std::string s;
        s.reserve(w.size());
        for (wchar_t c : w) s += char(c);
        return s;
    }
#else
    char buf[PATH_MAX + 2] = {};
    ssize_t n = readlink("/proc/self/exe", buf, PATH_MAX);
    if (n > 0) return std::string(buf, size_t(n));
#endif
    return "";
}

inline std::string st_lower_slashes(std::string s) {
    for (auto& c : s) {
        if (c == '\\') c = '/';
        c = char(std::tolower(static_cast<unsigned char>(c)));
    }
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

// The home-recognition law itself: given an exe path, return the home
// directory (the ByTrader folder) when the path has the shape
// <install-root>/ByTrader/<exe>, else "". Pure function — unit-tested by
// the battery harness (T26b), no filesystem access.
inline std::string home_dir_for(const std::string& exe_path_str) {
    if (exe_path_str.empty()) return "";
    std::filesystem::path dir =
        std::filesystem::path(exe_path_str).parent_path();
    if (dir.empty()) return "";
    std::string dirn = st_lower_slashes(dir.filename().string());
    if (dirn != "bytrader") return "";
    std::filesystem::path gp = dir.parent_path();
    if (gp.empty()) return "";
    std::string gpn = st_lower_slashes(gp.string());
#if defined(_WIN32)
    char buf[MAX_PATH + 2] = {};
    for (const char* var : {"ProgramFiles", "ProgramW6432"}) {
        DWORD n = GetEnvironmentVariableA(var, buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH &&
            gpn == st_lower_slashes(std::string(buf)))
            return dir.string();
    }
    return "";
#else
    if (gpn == "/opt" || gpn == "/usr/local") return dir.string();
    return "";
#endif
}

// the exe's own home ("", unless the exe is installed at home)
inline std::string exe_home() { return home_dir_for(exe_path()); }

inline bool st_truthy(const std::string& v) {
    std::string x = st_lower_slashes(v);
    return x == "on" || x == "1" || x == "true" || x == "yes";
}

inline std::string st_trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n\"'");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n\"'");
    return s.substr(a, b - a + 1);
}

// parse one directory's settings.ini (missing file = defaults)
inline Settings load_settings_dir(const std::string& dir) {
    Settings s;
    if (dir.empty()) return s;
    std::ifstream f(std::filesystem::path(dir) / "settings.ini");
    if (!f) return s;
    std::string line;
    while (std::getline(f, line)) {
        size_t h = line.find_first_of("#;");
        if (h != std::string::npos) line = line.substr(0, h);
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = st_lower_slashes(st_trim(line.substr(0, eq)));
        std::string v = st_trim(line.substr(eq + 1));
        if (k == "force") s.force = st_truthy(v);
        else if (k == "compress") s.compress = st_truthy(v);
        else if (k == "results_folder") s.results_folder = v;
    }
    s.have_file = true;
    return s;
}

// process-wide settings: read once from the exe's own folder
inline const Settings& settings() {
    static Settings s = load_settings_dir(
        std::filesystem::path(exe_path()).parent_path().string());
    return s;
}

// generate the commented default settings.ini — ONLY called for an exe
// living in its install home (see ensure_home_settings)
inline std::string default_settings_ini(const std::string& home) {
    std::string r;
    r += "# ByTrader settings\n";
    r += "# This file exists because ByTrader is installed in its home\n";
    r += "# (" + home + "). Portable copies never create it; delete any line\n";
    r += "# to fall back to that key's built-in default. Values are on/off\n";
    r += "# (1/0/true/false/yes/no are also accepted); blank lines and #-\n";
    r += "# or ;-comments are ignored.\n";
    r += "\n";
    r += "# force — content matching. off: only files/folders whose recorded\n";
    r += "#   NAME matches the patch are touched (default). on: renamed or\n";
    r += "#   moved targets are also found by their SHA-256 content — same\n";
    r += "#   as ending a command with the keyword `force`.\n";
    r += "force = off\n";
    r += "\n";
    r += "# compress — compression for created patches when the command has\n";
    r += "#   no explicit `compress` keyword. off: store deltas raw (default).\n";
    r += "#   on: LZMA2-compress payload blobs (smaller patch, slower create).\n";
    r += "compress = off\n";
    r += "\n";
    r += "# results_folder — where created patches land when the command has\n";
    r += "#   no explicit `result` argument. Empty: next to the base (default).\n";
    r += "#   An absolute path or any path ending in / is treated as a folder.\n";
    r += "results_folder =\n";
    return r;
}

// create settings.ini when (and only when) the exe is at its install home
inline void ensure_home_settings() {
    std::string home = exe_home();
    if (home.empty()) return;
    std::filesystem::path ini = std::filesystem::path(home) / "settings.ini";
    std::error_code ec;
    if (std::filesystem::exists(ini, ec)) return;
    std::ofstream f(ini);
    if (!f) return;
    f << default_settings_ini(home);
}

}  // namespace byt
