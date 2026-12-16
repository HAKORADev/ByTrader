// ByTrader — main.cpp: CLI (one-line keyword style).
#include "auto.hpp"
#include "bytr.hpp"
#include "gpu.hpp"
#include "settings.hpp"
#include "sha256.hpp"

#include <cstring>
#include <filesystem>
#include <iostream>

namespace byt {
namespace fs = std::filesystem;

static const char* HELP =
    "ByTrader 1.1.1 — binary differ and patcher. File or folder, any format.\n"
    "Hash-gated (SHA-256): a delta only applies to the exact state it was\n"
    "made from. MIT. No dependencies.\n"
    "\n"
    "create:\n"
    "  bytrader credeo base [vVER] \"file\" target [vVER] \"file\" [target ...]\n"
    "            [result \"path\"] [compress]\n"
    "  bytrader credef [up|down|bi] base [vVER] \"folder\" target [vVER] \"folder\"\n"
    "            [target ...] [result \"path\"] [compress]\n"
    "  bytrader crede ...     auto file/folder (still validates types)\n"
    "    up (default) = upgrade delta, down = downgrade delta,\n"
    "    bi = both directions in one file. result: a path ending with a\n"
    "    slash is a folder (created if needed); anything else is the output\n"
    "    file (+.bytr). Default: next to the base, first 10 chars of its\n"
    "    name + _<timestamp_ms>.bytr (settings.ini can change the default\n"
    "    folder and compression).\n"
    "apply:\n"
    "  bytrader update \"file-or-folder\" patch \"file.bytr\" [target \"ver\"]\n"
    "  bytrader downgrade \"file-or-folder\" patch \"file.bytr\"\n"
    "  bytrader \"file-or-folder\" patch \"file.bytr\"   (auto by hash)\n"
    "auto (drop mode — also what happens when a .bytr is dropped on the exe):\n"
    "  bytrader \"patch.bytr\" [root \"dir\"] [force]\n"
    "    resolves what to patch under the folder bytrader lives in (or the\n"
    "    given root), validates every path by hash, applies, and skips\n"
    "    cleanly if the target is already at the newest recorded version.\n"
    "    force: opt-in — also match targets by their SHA-256 content, so\n"
    "    renamed or moved files and folders are found too. Without it, a\n"
    "    content-only match is reported and left untouched.\n"
    "  bytrader check \"patch.bytr\" [root \"dir\"] [force]  (resolve + validate)\n"
    "inspect:\n"
    "  bytrader info \"a.bytr\" [\"b.bytr\" ...]\n"
    "gpu:\n"
    "  bytrader gpu           (CUDA device report — the hashing backend)\n"
    "help:\n"
    "  bytrader help\n";

static void help() {
    std::cout << HELP;
}

struct Args {
    // token stream helpers
    static bool is_kw(const std::string& s) {
        return s == "base" || s == "target" || s == "result" ||
               s == "compress" || s == "patch" || s == "up" || s == "down" ||
               s == "bi" || s == "target_ver";
    }
};

static std::string unquote(const std::string& s) {
    // accept with or without quotes; strip matching quotes
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        return s.substr(1, s.size() - 2);
    return s;
}

        std::string pending_ver;

static bool looks_version(const std::string& s) {
    return s.size() >= 2 && s[0] == 'v' && s.find('/') == std::string::npos &&
           s.find('\\') == std::string::npos;
}

static void validate_kind(const std::string& p, bool want_dir, bool must_exist) {
    std::error_code ec;
    if (!fs::exists(fs::path(p), ec))
        throw Fail("path does not exist: " + p);
    if (want_dir && !fs::is_directory(fs::path(p), ec))
        throw Fail("expected a FOLDER but \"" + p + "\" is a file — use the "
                   "matching creator");
    if (!want_dir && !fs::is_regular_file(fs::path(p), ec))
        throw Fail("expected a FILE but \"" + p + "\" is a folder — use the "
                   "matching creator");
}

static void print_result(const ResultPaths& rp) {
    for (auto& w : rp.written) std::cout << "  wrote   : " << w << "\n";
    for (auto& d : rp.deleted) std::cout << "  deleted : " << d << "\n";
    size_t kept = rp.kept.size();
    if (kept) std::cout << "  kept    : " << kept << " file(s) already correct\n";
    for (auto& u : rp.unknown) std::cout << "  ignored : " << u << "\n";
}

static void print_gpu_line() {
    GpuRun g = gpu_last_run();
    if (!g.used) return;
    std::cout << "gpu       : " << g.device << " — hashed " << g.files
              << " files, VRAM used " << hsize(g.vram_used) << " of "
              << hsize(g.vram_total) << "\n";
}

#if defined(_WIN32)
#include <io.h>
static bool stdin_is_tty() { return _isatty(0) != 0; }
#else
#include <unistd.h>
static bool stdin_is_tty() { return isatty(0) == 1; }
#endif

static int run_auto(const std::string& bytr, const std::string& root,
                    bool dry, bool force_kw) {
    AutoResult r = auto_apply(bytr, root, dry, force_kw);
    // session-45 (Program-Files law): when the tool cannot resolve the
    // target and the user can help, wait for a folder path. Works when the
    // .bytr is double-clicked (console stays open) or dropped on the exe.
    int asks = 0;
    // interactive only for a human at a terminal (double-click / drop):
    // scripted runs and the C API fail fast, exactly as before
    while (!r.ok && r.need_input && !dry && stdin_is_tty() && asks < 3) {
        std::cout << "\n" << r.prompt;
        std::cout.flush();
        std::string line;
        if (!std::getline(std::cin, line)) break;
        // strip quotes/whitespace (Explorer "Copy as path" adds quotes)
        while (!line.empty() && (line.back() == '"' || line.back() == ' ' ||
                                 line.back() == '\r'))
            line.pop_back();
        while (!line.empty() && (line.front() == '"' || line.front() == ' '))
            line.erase(line.begin());
        if (line.empty()) break;
        asks++;
        r = auto_apply(bytr, line, dry, force_kw);
    }
    if (!r.ok && r.need_input && !stdin_is_tty()) {
        // not interactive: surface the ask in the error text
        std::fprintf(stderr, "bytrader: error: %s\n%s\n", r.error.c_str(),
                     r.prompt.c_str());
        return 1;
    }
    if (!r.ok && r.need_input && asks >= 3) {
        std::fprintf(stderr, "bytrader: giving up after %d tries — put "
                             "bytrader.exe next to the game (or drop the "
                             "folder path in the terminal).\n", asks);
        return 1;
    }
    if (!r.ok) {
        std::fprintf(stderr, "bytrader: error: %s\n", r.error.c_str());
        return 1;
    }
    std::cout << "patch     : " << bytr << "\n";
    std::cout << "root      : " << r.root << "\n";
    std::cout << (r.kind ? "folder    : " : "target    : ") << r.what << "\n";
    std::cout << "state     : " << r.message << "\n";
    if (r.written) std::cout << "written   : " << r.written << "\n";
    if (r.deleted) std::cout << "deleted   : " << r.deleted << "\n";
    if (r.kept) std::cout << "kept      : " << r.kept << " already correct\n";
    if (r.unknown)
        std::cout << "untouched : " << r.unknown << " (content not recognized)\n";
    if (r.dry_run) std::cout << "(dry run — nothing written)\n";
    print_gpu_line();
    return 0;
}

int run(int argc, char** argv) {
    // install-home law: an exe living in <Program Files>\ByTrader (or
    // /opt/ByTrader, /usr/local/ByTrader) generates its commented
    // settings.ini once; portable copies never write one
    ensure_home_settings();

    if (argc < 2) {
        help();
        return 0;
    }
    std::string cmd = argv[1];

    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        help();
        return 0;
    }
    if (cmd == "version" || cmd == "--version") {
        std::cout << "ByTrader 1.1.1\n";
        return 0;
    }

    if (cmd == "gpu") {
        std::cout << gpu_report();
        return gpu_available() ? 0 : 1;
    }

    if (cmd == "info") {
        if (argc < 3) throw Fail("info needs at least one .bytr path");
        for (int i = 2; i < argc; i++) {
            Bytr b = parse(unquote(argv[i]));
            std::cout << info_string(b, unquote(argv[i]));
            if (i + 1 < argc) std::cout << "\n";
        }
        return 0;
    }

    if (cmd == "check") {
        if (argc < 3) throw Fail("check needs a .bytr path");
        std::string bytr = unquote(argv[2]);
        std::string root;
        bool force_kw = false;
        for (int i = 3; i < argc; i++) {
            std::string a = argv[i];
            if (a == "root") {
                if (i + 1 >= argc) throw Fail("root needs a directory argument");
                root = unquote(argv[++i]);
                continue;
            }
            if (a == "force") { force_kw = true; continue; }
            throw Fail("unexpected argument: " + a);
        }
        return run_auto(bytr, root, true, force_kw);
    }

    // bare .bytr path(s) -> auto-apply (drop mode: resolve under the folder
    // bytrader lives in, hash-validate, apply or skip-if-latest)
    if (cmd.size() > 5 && cmd.substr(cmd.size() - 5) == ".bytr") {
        std::string root;
        bool force_kw = false;
        for (int i = 2; i < argc; i++) {
            std::string a = argv[i];
            if (a == "root") {
                if (i + 1 >= argc) throw Fail("root needs a directory argument");
                root = unquote(argv[++i]);
                continue;
            }
            if (a == "force") { force_kw = true; continue; }
            throw Fail("unexpected argument: " + a);
        }
        return run_auto(cmd, root, false, force_kw);
    }

    if (cmd == "credeo" || cmd == "credef" || cmd == "crede") {
        bool want_dir;
        if (cmd == "credeo") want_dir = false;
        else if (cmd == "credef") want_dir = true;
        else want_dir = false;  // resolved dynamically

        Dir dir = Dir::Up;
        std::string base, base_ver;
        std::vector<std::pair<std::string, std::string>> targets;
        std::string result_arg;
        // session-47: settings.ini provides the defaults (compress on/off,
        // results_folder); explicit keywords still win
        bool compress = settings().compress;
        bool have_dir_token = false;

        int i = 2;
        if (cmd == "credef" && i < argc &&
            (std::string(argv[i]) == "up" || std::string(argv[i]) == "down" ||
             std::string(argv[i]) == "bi")) {
            std::string d = argv[i];
            dir = d == "up" ? Dir::Up : (d == "down" ? Dir::Down : Dir::Bi);
            have_dir_token = true;
            i++;
        }
        int expect = 0;  // 0=none 1=base 2=target
        for (; i < argc; i++) {
            std::string a = argv[i];
            if (a == "base") { expect = 1; continue; }
            if (a == "target") { expect = 2; continue; }
            if (a == "result") {
                if (i + 1 >= argc) throw Fail("result needs a path argument");
                result_arg = unquote(argv[++i]);
                expect = 0;
                continue;
            }
            if (a == "compress") { compress = true; expect = 0; continue; }
            if (a == "up" || a == "down" || a == "bi") {
                if (!have_dir_token) {
                    dir = a == "up" ? Dir::Up : (a == "down" ? Dir::Down : Dir::Bi);
                    have_dir_token = true;
                    continue;
                }
                throw Fail("unexpected token: " + a);
            }
            if (expect != 0 && looks_version(a)) {
                // version metadata token: v + anything, right before the path
                pending_ver = a.substr(1);
                continue;
            }
            if (expect != 0) {
                std::string path = unquote(a);
                // dynamic kind detection for crede
                if (cmd == "crede" && base.empty() && targets.empty()) {
                    std::error_code ec;
                    if (fs::is_directory(fs::path(path), ec)) want_dir = true;
                }
                validate_kind(path, want_dir, true);
                if (expect == 1) {
                    base = path;
                    // version token was captured before the path
                    base_ver = pending_ver;
                    pending_ver.clear();
                    expect = 0;
                } else {
                    targets.emplace_back(path, pending_ver);
                    pending_ver.clear();
                    expect = 2;  // more targets allowed
                }
                continue;
            }
            throw Fail("unexpected argument: " + a);
        }
        if (base.empty()) throw Fail("missing base \"path\"");
        if (targets.empty()) throw Fail("missing target \"path\"");
        std::string out_path = resolve_result_path(
            base, result_arg.empty() ? settings().results_folder : result_arg);
        std::vector<u8> blob = want_dir
            ? create_folder(base, base_ver, targets, dir, compress)
            : create_file(base, base_ver, targets, dir, compress);
        write_file(out_path, blob.data(), blob.size());
        Bytr check = parse(out_path);
        std::cout << "wrote " << out_path << " (" << hsize(u64(blob.size()))
                  << ")\n";
        std::cout << info_string(check, out_path);
        print_gpu_line();
        return 0;
    }

    if (cmd == "update" || cmd == "downgrade" || cmd == "patch") {
        int force = cmd == "update" ? 1 : (cmd == "downgrade" ? 2 : 0);
        if (argc < 4) throw Fail("usage: bytrader update \"path\" patch \"file.bytr\"");
        std::string what = unquote(argv[2]);
        validate_kind(what, fs::is_directory(fs::path(what)), true);
        int i = 3;
        if (std::string(argv[i]) != "patch")
            throw Fail("expected the patch keyword: bytrader update \"path\" patch \"file.bytr\"");
        i++;
        std::string instr = unquote(argv[i++]);
        validate_kind(instr, false, true);
        std::string want_ver;
        for (; i < argc; i++) {
            std::string a = argv[i];
            if (a == "target") {
                if (i + 1 >= argc) throw Fail("target needs a version argument");
                want_ver = unquote(argv[++i]);
                continue;
            }
            throw Fail("unexpected argument: " + a);
        }
        Bytr b = parse(instr);
        ResultPaths rp = apply(b, instr, what, force, want_ver);
        std::cout << "patched with " << instr << "\n";
        print_result(rp);
        print_gpu_line();
        return 0;
    }

    // bare form: bytrader "path" patch "file.bytr"
    {
        std::string what = unquote(argv[1]);
        if (argc >= 4 && std::string(argv[2]) == "patch") {
            std::string instr = unquote(argv[3]);
            validate_kind(instr, false, true);
            std::string want_ver;
            for (int i = 4; i < argc; i++) {
                std::string a = argv[i];
                if (a == "target") {
                    if (i + 1 >= argc) throw Fail("target needs a version argument");
                    want_ver = unquote(argv[++i]);
                    continue;
                }
                throw Fail("unexpected argument: " + a);
            }
            Bytr b = parse(instr);
            ResultPaths rp = apply(b, instr, what, 0, want_ver);
            std::cout << "patched with " << instr << "\n";
            print_result(rp);
            print_gpu_line();
            return 0;
        }
    }

    throw Fail("unknown command: " + cmd + "  (try: bytrader help)");
}

}  // namespace byt

int main(int argc, char** argv) {
    try {
        return byt::run(argc, argv);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "bytrader: error: %s\n", e.what());
        return 1;
    }
}
