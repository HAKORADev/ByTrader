// ByTrader — auto.hpp: drop/auto mode (resolve targets under the folder
// where bytrader itself lives, validate by hash, apply or skip-if-latest).
#pragma once
#include <string>

namespace byt {

struct AutoResult {
    bool ok = false;
    bool already_latest = false;
    bool dry_run = false;
    int state = 3;  // 0 = base, 1 = intermediate target, 2 = last target, 3 = unknown
    int kind = 0;   // 0 = file patch, 1 = folder patch
    int written = 0, deleted = 0, kept = 0, unknown = 0;
    std::string what;      // resolved target path (file) or folder path
    std::string root;      // the root actually used
    std::string from_ver;  // version detected at the resolved path ("" if unknown)
    std::string to_ver;    // version after a real run
    std::string message;   // one-line human summary
    std::string error;     // set when ok == false
    // session-45 (Program-Files / pointed-search law): when resolution fails
    // and the user can help, need_input=1 and prompt carries the exact ask
    // ("point me at the folder that contains ..."). The CLI waits on stdin;
    // library callers may render the prompt in their own UI.
    bool need_input = false;
    std::string prompt;
};

// Directory of the running bytrader binary (its own folder — the drop zone).
std::string exe_dir();

// Resolve + validate + apply one .bytr. root_override: use this root instead
// of the bytrader binary's own folder (empty string = auto). dry_run: resolve
// and report, never write. force_kw: content matching opt-in (the `force`
// keyword) — settings.ini force=on also unlocks it (see settings.hpp).
AutoResult auto_apply(const std::string& bytr_path, const std::string& root_override,
                      bool dry_run, bool force_kw = false);

}  // namespace byt
