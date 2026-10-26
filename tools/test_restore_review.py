#!/usr/bin/env python3
"""Exercise the production restore initializer without loading plugins or GPUs."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPILER = None

STUBS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
typedef uint32_t u32;
#define RESTORE_VERSION_MIN 800
#define ATTACK_MODE_MULTI_HYBRID 13
#define SHOOTER_MULTI_HASH_SHARED_MODE 79997
typedef struct { char *session_dir; } folder_config_t;
typedef struct { int version, argc; char **argv; u32 multi_hash_modes_pos; } restore_data_t;
typedef struct {
  bool enabled, restore_execute, print_only;
  char *eff_restore_file, *new_restore_file;
  int argc; char **argv; restore_data_t *rd;
  int masks_pos_prev, dicts_pos_prev, words_cur_prev;
} restore_ctx_t;
typedef struct {
  int usage, backend_info, hash_info;
  bool benchmark, keyspace, left, show, speed_only, progress_only, version, identify;
  bool restore_enable, restore, restore_position, multi_hash_modes_chgd, multi_hash_modes_shared;
  char *lookup, *restore_file_path, *session;
  int attack_mode, hc_argv_original_cnt; char **hc_argv_original;
  int *multi_hash_modes_buf; u32 multi_hash_modes_cnt, multi_hash_modes_pos; int hash_mode;
} user_options_t;
typedef struct {
  folder_config_t *folder_config; restore_ctx_t *restore_ctx; user_options_t *user_options;
} hashcat_ctx_t;
static int reads, prints, errors;
static bool read_argv, read_chdir;
static int init_rc, read_rc;
static char *hcstrdup (const char *s) {
  char *p = malloc (strlen (s) + 1); assert (p); strcpy (p, s); return p;
}
static void hc_asprintf (char **out, const char *fmt, ...) {
  char buf[1024]; va_list ap; va_start (ap, fmt);
  vsnprintf (buf, sizeof (buf), fmt, ap); va_end (ap); *out = hcstrdup (buf);
}
static int init_restore (hashcat_ctx_t *ctx) { (void) ctx; return init_rc; }
static int read_restore (hashcat_ctx_t *ctx, bool with_argv, bool with_chdir) {
  (void) ctx; reads++; read_argv = with_argv; read_chdir = with_chdir; return read_rc;
}
static void print_restore_command (hashcat_ctx_t *ctx, int argc, char **argv) {
  (void) ctx; (void) argc; (void) argv; prints++;
}
static void event_log_error (hashcat_ctx_t *ctx, const char *fmt, ...) {
  (void) ctx; (void) fmt; errors++;
}
"""

CASES = r"""
int main (void) {
  char *argv[] = { "hashcat", "--multi-hash-modes=0,1000", NULL };
  int modes[] = { 0, 1000 };
  for (int scenario = 0; scenario < 9; scenario++) {
    reads = prints = errors = 0; read_argv = read_chdir = false;
    init_rc = read_rc = 0;
    folder_config_t fc = { "." };
    restore_data_t rd = { 800, 2, argv, 1 };
    restore_ctx_t rc = { 0 }; rc.rd = &rd;
    user_options_t u = { 0 };
    u.restore_enable = true; u.session = "test";
    u.multi_hash_modes_buf = modes; u.multi_hash_modes_cnt = 2;
    u.multi_hash_modes_chgd = true; u.hash_mode = 42;
    hashcat_ctx_t ctx = { &fc, &rc, &u };
    u.restore = scenario == 0 || scenario == 5;
    u.restore_position = !u.restore;
    if (scenario == 2) rd.multi_hash_modes_pos = 2;
    if (scenario == 3) u.multi_hash_modes_shared = true;
    if (scenario == 4) u.multi_hash_modes_chgd = false;
    if (scenario == 5) rd.version = 799;
    if (scenario == 6) { u.multi_hash_modes_chgd = false; rd.multi_hash_modes_pos = 0; }
    if (scenario == 7) { u.attack_mode = 13; u.hc_argv_original_cnt = 2; u.hc_argv_original = argv; }
    if (scenario == 8) read_rc = -1;
    const int result = restore_ctx_init (&ctx, 2, argv);
    assert (reads == 1);
    assert (read_argv == u.restore && read_chdir == !u.restore);
    if (scenario == 0) {
      assert (result == 0 && prints == 1 && rc.print_only && !rc.restore_execute);
      assert (u.hash_mode == 42 && u.multi_hash_modes_pos == 0);
      assert (u.multi_hash_modes_buf == modes);
    } else if (scenario == 2 || scenario == 4 || scenario == 5 || scenario == 8) {
      assert (result == -1 && prints == 0 && !rc.restore_execute);
      assert (u.hash_mode == 42);
    } else {
      assert (result == 0 && prints == 0 && rc.restore_execute && !rc.print_only);
      assert (u.hash_mode == (scenario == 3 ? SHOOTER_MULTI_HASH_SHARED_MODE :
                            scenario == 6 ? 42 : 1000));
      if (scenario == 7) assert (rc.argv == argv);
    }
    free (rc.eff_restore_file); free (rc.new_restore_file);
  }
  puts ("PASS: 9 restore review/position/queue scenarios");
}
"""


class RestoreReviewTests(unittest.TestCase):
    def test_production_initializer(self):
        source = (ROOT / "src" / "restore.c").read_text(encoding="utf-8")
        start = source.index("int restore_ctx_init (")
        end = source.index("\nvoid restore_ctx_destroy (", start)
        initializer = source[start:end]
        self.assertNotIn("user_options_getopt", initializer)
        self.assertNotIn("user_options_init", initializer)
        self.assertNotIn("<<<<<<<", initializer)
        build = ROOT / ".restore-review-test-build"
        build.mkdir(exist_ok=False)
        try:
            unit = build / "restore_review.c"
            exe = build / ("restore_review.exe" if os.name == "nt" else "restore_review")
            unit.write_text(STUBS + initializer + CASES, encoding="utf-8")
            subprocess.run(
                [COMPILER, "-std=c11", "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(exe)],
                check=True, cwd=ROOT,
            )
            subprocess.run([str(exe)], check=True, cwd=ROOT)
        finally:
            shutil.rmtree(build)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", default=os.environ.get("CC", "gcc"))
    args, remaining = parser.parse_known_args()
    COMPILER = args.cc
    unittest.main(argv=[__file__] + remaining)
