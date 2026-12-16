/* ByTrader — embeddable C API (bytrader.h).
 *
 * Drop-in updater for other developers: put bytrader (or the static library)
 * next to your app, ship .bytr patch files, and let anything — your game, a
 * launcher, an installer — apply them.
 *
 * The .bytr format records every state's SHA-256, so applying is always
 * hash-gated: nothing is touched unless its content matches a state the patch
 * was made from.
 *
 * Compile:  cc my_updater.c -lbytrader_core -lstdc++ -lm   (static core lib)
 * Or just shell out:  bytrader "path/to/file.bytr" [root "dir"]
 *
 * MIT license (same as ByTrader).
 */
#ifndef BYTRADER_H
#define BYTRADER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result of bt_apply_auto. All strings are NUL-terminated and truncated to
 * their buffer size if longer. */
typedef struct {
    int ok;              /* 1 = resolved + handled, 0 = error (see error[])   */
    int already_latest;  /* 1 = target already at the newest recorded state   */
    int dry_run;         /* 1 = validation-only pass, nothing was written     */
    int state;           /* 0 base, 1 intermediate, 2 latest, 3 unknown       */
    int kind;            /* 0 file patch, 1 folder patch                      */
    int written;         /* files/folders written                             */
    int deleted;         /* entries deleted                                   */
    int kept;            /* entries already correct                           */
    int unknown;         /* entries left untouched (content not recognized)   */
    char what[1024];     /* resolved patch target path                        */
    char root[1024];     /* the root actually used                            */
    char from_ver[128];  /* version detected before the run ("" if unknown)   */
    char to_ver[128];    /* version after the run ("" if unknown)             */
    char error[512];     /* human-readable failure reason when ok == 0        */
} bt_auto_result;

/* Apply (or dry-run) a .bytr patch against targets resolved under root_dir.
 *
 *   bytr_path : path to the .bytr file (UTF-8/ANSI, as the platform accepts)
 *   root_dir  : folder to resolve targets under. NULL or "" = the folder the
 *               bytrader binary/library lives in (the drop-zone default).
 *   dry_run   : 1 = resolve + validate + report, never write.
 *   out       : filled on both success and failure (may not be NULL).
 *
 * Returns 0 on success (ok==1 in out), 1 on handled failure (ok==0, error[]
 * set), -1 on argument error. This function does not throw.
 */
int bt_apply_auto(const char* bytr_path, const char* root_dir,
                  int dry_run, bt_auto_result* out);

/* Same version string the CLI reports (`bytrader version`). */
const char* bt_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* BYTRADER_H */
