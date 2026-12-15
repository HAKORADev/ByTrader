/* hello_bytrader.c — smallest possible ByTrader consumer (library mode).
 *
 * Build (linux):  cc hello_bytrader.c -I../include -L../build \
 *                     -lbytrader_core -lstdc++ -lm -o hello
 * Build (mingw):  x86_64-w64-mingw32-gcc hello_bytrader.c -I../include \
 *                     -L../build -lbytrader_core -static -o hello.exe
 * Run:            ./hello path/to/patch.bytr [root-dir]
 */
#include <bytrader.h>
#include <stdio.h>

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: %s patch.bytr [root]\n", argv[0]);
        return 2;
    }
    bt_auto_result r;
    int rc = bt_apply_auto(argv[1], argc > 2 ? argv[2] : NULL, 0, &r);
    printf("bytrader %s\n", bt_version_string());
    if (!r.ok) {
        fprintf(stderr, "error: %s\n", r.error);
        return 1;
    }
    printf("root    : %s\n", r.root);
    printf("target  : %s\n", r.what);
    printf("result  : %s\n", r.already_latest ? "already latest, nothing to do"
                                               : "patched");
    printf("counts  : written=%d deleted=%d kept=%d untouched=%d\n",
           r.written, r.deleted, r.kept, r.unknown);
    return rc;
}
