"""Compile CPU-only probes for the standard Shooter/upstream compatibility boundaries."""

from pathlib import Path
import ctypes
import os
import re
import json
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shutil.which("gcc")
PRELUDE = """
#include "common.h"
#include "types.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
"""

def extract(source, name):
    match = re.search(r"^[^\n;]*\b" + name + r"\s*\([^;]*?\)\s*\n\{", source, re.M)
    if match is None:
        raise AssertionError(name)
    masked = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                    lambda item: " " * len(item[0]), source, flags=re.S)
    end = source.index("{", match.start()) + 1
    depth = 1
    while depth:
        depth += (masked[end] == "{") - (masked[end] == "}")
        end += 1
    return source[match.start():end]

@unittest.skipUnless(CC, "gcc must be on PATH")
class StandardCompatibilityTests(unittest.TestCase):
    def test_candidate_status_selects_every_active_device_in_order(self):
        source = (ROOT / "src" / "terminal.c").read_text()
        constant = re.search(r"^#define CANDIDATES_DEVICES_MAX .+$", source, re.M)[0]
        self.assertIn("status_sample_devices (hashcat_status, shown, &shown_cnt, CANDIDATES_DEVICES_MAX);", source)
        program = PRELUDE + """
static u32 get_random_num(u32 min, u32 max) {
  (void)min; return max;
}
""" + constant + "\n" + extract(source, "status_sample_devices") + """
int main(void) {
  hashcat_status_t status = {0};
  int shown[CANDIDATES_DEVICES_MAX], count = -1;
  assert(CANDIDATES_DEVICES_MAX == DEVICES_MAX);
  assert(status_sample_devices(&status, shown, &count, CANDIDATES_DEVICES_MAX) == 0);
  assert(count == 0);
  status.device_info_cnt = 12;
  for (int i = 0; i < 12; i++) status.device_info_buf[i].guess_candidates_dev = "a -> z";
  assert(status_sample_devices(&status, shown, &count, CANDIDATES_DEVICES_MAX) == 12);
  assert(count == 12);
  for (int i = 0; i < count; i++) assert(shown[i] == i);
  status.device_info_buf[1].idle_dev = true;
  status.device_info_buf[3].skipped_dev = true;
  status.device_info_buf[5].skipped_warning_dev = true;
  status.device_info_buf[7].guess_candidates_dev = NULL;
  assert(status_sample_devices(&status, shown, &count, CANDIDATES_DEVICES_MAX) == 8);
  assert(count == 8);
  const int expected[] = {0, 2, 4, 6, 8, 9, 10, 11};
  for (int i = 0; i < count; i++) assert(shown[i] == expected[i]);
  assert(status_sample_devices(&status, shown, &count, 0) == 8);
  assert(count == 0);
  return 0;
}
"""
        self.compile_run(program)

    def test_phpbb_second_stage_kernel_bits(self):
        source = (ROOT / "src" / "modules" / "phpbb3_bcrypt_shared.h").read_text()
        self.assertNotIn("OPTS_TYPE_INIT2", source)
        self.assertNotIn("OPTS_TYPE_LOOP2", source)
        self.assertRegex(source, r"module_ctx->module_kern_bits\s*=\s*module_kern_bits;")
        callback = re.search(r"^u64\s+module_kern_bits.*$", source, re.M)[0]
        self.compile_run(PRELUDE + callback + """
int main(void) {
  assert(module_kern_bits(NULL, NULL, NULL) == (KERN_BIT_INIT2 | KERN_BIT_LOOP2));
  return 0;
}
""")

    def test_rust_plugin_version_readers(self):
        compiler = shutil.which("rustc")
        if not compiler:
            self.skipTest("rustc must be on PATH")
        unit = ROOT / "obj" / "standard-rust-version.rs"
        binary = unit.with_suffix(".exe" if os.name == "nt" else "")
        try:
            for crate in ("bridges/dynamic_hash", "bridges/generic_hash", "feeds/random"):
                directory = ROOT / "Rust" / crate
                source = (directory / "build.rs").read_text()
                program = ""
                for name in ("read_hashcat_version", "pack_version"):
                    start = source.index(f"fn {name}(")
                    program += source[start:source.index("\n}", start) + 2] + "\n"
                program += """
fn main() {
    let version = read_hashcat_version();
    assert_eq!(version, "8.0.0-shooter");
    assert_eq!(pack_version(&version), 8u64 << 48);
}
"""
                unit.write_text(program)
                subprocess.run([compiler, "--edition=2024", str(unit), "-o", str(binary)],
                               cwd=ROOT, check=True, capture_output=True)
                subprocess.run([str(binary)], cwd=directory, check=True, capture_output=True)
        finally:
            unit.unlink(missing_ok=True)
            binary.unlink(missing_ok=True)

    def test_native_version_reports_integrated_source_baseline(self):
        binary = ROOT / "hashcat.exe"
        if not binary.exists():
            self.skipTest("build hashcat.exe first")
        result = subprocess.run([str(binary), "--version"], cwd=ROOT, check=True, capture_output=True)
        self.assertTrue(result.stdout.startswith(b"v8.0.0-shooter"), result.stdout)

    def test_context_reset_invalidation_and_failures(self):
        source = (ROOT / "src" / "backend.c").read_text(encoding="utf-8")
        program = PRELUDE + r'''
#include "ext_cuda.h"
static int fail_destroy, fail_create, fail_pop, fail_host;
static int destroys, creates, pops, host_frees, binds, unbinds;
int hc_dev_bind(hashcat_ctx_t *ctx, hc_device_param_t *dp) {
  (void)ctx; (void)dp; binds++; return 0;
}
int hc_dev_unbind(hashcat_ctx_t *ctx, hc_device_param_t *dp) {
  (void)ctx; (void)dp; unbinds++; return 0;
}
int hc_cuMemFreeHost(void *ctx, void *ptr) {
  (void)ctx; (void)ptr; host_frees++; return fail_host ? -1 : 0;
}
int hc_cuCtxDestroy(void *ctx, CUcontext value) {
  (void)ctx; (void)value; destroys++; return fail_destroy ? -1 : 0;
}
int hc_cuCtxCreate(void *ctx, CUcontext *value, unsigned flags, CUdevice dev) {
  (void)ctx; (void)flags; (void)dev; creates++;
  if (fail_create) return -1;
  *value = (CUcontext)2; return 0;
}
int hc_cuCtxPopCurrent(void *ctx, CUcontext *value) {
  (void)ctx; pops++; *value = (CUcontext)2; return fail_pop ? -1 : 0;
}
static void device_skip(hc_device_param_t *dp, const char *reason) {
  (void)reason; dp->skipped = true;
}
'''
        program += extract(source, "shooter_cuda_launch_host_release") + "\n"
        program += extract(source, "backend_session_context_reset") + r'''
static int zero(const void *ptr, size_t len) {
  const unsigned char *bytes = ptr;
  for (size_t i = 0; i < len; i++) if (bytes[i]) return 0;
  return 1;
}
int main(void) {
  assert(BACKEND_DEVICES_KEEPFREE == 1);
  assert(WORKLOAD_PROFILE == 2);
  backend_ctx_t *backend = calloc(1, sizeof(*backend));
  hc_device_param_t *devices = calloc(2, sizeof(*devices));
  hashcat_ctx_t ctx = {0};
  ctx.backend_ctx = backend;
  assert(backend_session_context_reset(&ctx) == 0);
  for (int scenario = 0; scenario < 5; scenario++) {
    memset(backend, 0, sizeof(*backend));
    memset(devices, 0, 2 * sizeof(*devices));
    backend->enabled = true; backend->devices_param = devices;
    backend->backend_devices_cnt = 2;
    backend->backend_devices_active = backend->cuda_devices_active = 2;
    destroys = creates = pops = host_frees = binds = unbinds = 0;
    fail_destroy = scenario == 1; fail_create = scenario == 2;
    fail_pop = scenario == 3; fail_host = scenario == 4;
    for (int i = 0; i < 2; i++) {
      devices[i].is_cuda = true;
      devices[i].cuda_context = (CUcontext)(uintptr_t)(10 + i);
      devices[i].launch_param_host = (void *)(uintptr_t)(20 + i);
      devices[i].launch_result_host = (void *)(uintptr_t)(30 + i);
      memset(devices[i].cuda_module, 1, sizeof(devices[i].cuda_module));
      memset(devices[i].cuda_function, 1, sizeof(devices[i].cuda_function));
      memset(devices[i].d_buf, 1, sizeof(devices[i].d_buf));
      memset(devices[i].d_pcfg_pool, 1, sizeof(devices[i].d_pcfg_pool));
      devices[i].cuda_stream = (CUstream)1;
      devices[i].cuda_event1 = (CUevent)1;
      devices[i].cuda_event2 = (CUevent)1;
      devices[i].cuda_event3 = (CUevent)1;
      devices[i].cuda_event_done = (CUevent)1;
      devices[i].launch_result_valid = true;
    }
    assert(backend_session_context_reset(&ctx) == (scenario ? -1 : 0));
    assert(binds == 2 && unbinds == 2 && host_frees == 4);
    assert(destroys == (fail_host ? 0 : 2));
    assert(creates == ((fail_destroy || fail_host) ? 0 : 2));
    assert(pops == ((fail_destroy || fail_create || fail_host) ? 0 : 2));
    for (int i = 0; i < 2; i++) {
      if (fail_destroy || fail_host) {
        assert(devices[i].cuda_context == (CUcontext)(uintptr_t)(10 + i));
        assert(!zero(devices[i].d_buf, sizeof(devices[i].d_buf)));
        assert(!devices[i].skipped);
      } else {
        assert(zero(devices[i].cuda_module, sizeof(devices[i].cuda_module)));
        assert(zero(devices[i].cuda_function, sizeof(devices[i].cuda_function)));
        assert(zero(devices[i].d_buf, sizeof(devices[i].d_buf)));
        assert(zero(devices[i].d_pcfg_pool, sizeof(devices[i].d_pcfg_pool)));
        assert(!devices[i].cuda_stream && !devices[i].cuda_event1);
        assert(!devices[i].cuda_event2 && !devices[i].cuda_event3);
        assert(!devices[i].cuda_event_done && !devices[i].launch_result_valid);
        assert(devices[i].skipped == (fail_create || fail_pop));
      }
      assert((devices[i].launch_param_host != NULL) == (bool)fail_host);
      assert((devices[i].launch_result_host != NULL) == (bool)fail_host);
    }
    assert(backend->backend_devices_active == ((fail_create || fail_pop) ? 0 : 2));
    assert(backend->cuda_devices_active == backend->backend_devices_active);
  }
  free(devices); free(backend); return 0;
}
'''
        self.compile_run(program)

    def compile_run(self, program, extra_sources=()):
        directory = ROOT / "obj"
        directory.mkdir(exist_ok=True)
        source = directory / "standard-compat-probe.c"
        binary = directory / "standard-compat-probe.exe"
        source.write_text(program, encoding="utf-8")
        result = subprocess.run(
            [CC, "-std=gnu99", "-Wall", "-Wextra", "-Werror",
             "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
             "-DHC_CORE_BUILD", "-DHC_PLUGIN_ABI_VERSION=800",
             "-I" + str(ROOT / "include"), "-I" + str(ROOT / "OpenCL"),
             "-I" + str(ROOT / "deps" / "OpenCL-Headers"),
             str(source), *(str(ROOT / item) for item in extra_sources),
             "-o", str(binary)],
            check=False, capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        try:
            return subprocess.run([str(binary)], cwd=directory, check=True, capture_output=True).stdout
        finally:
            (directory / "standard-compat-model.pcfg").unlink(missing_ok=True)

    def test_raw_stdout_default_and_opt_in_hex(self):
        source = (ROOT / "src" / "stdout.c").read_text(encoding="utf-8")
        program = PRELUDE + '#include "convert.h"\n'
        program += extract(source, "stdout_append") + r'''
int main(void) {
  #if defined(_WIN)
  #define EOL "\r\n"
  #else
  #define EOL "\n"
  #endif
  char out[2048];
  const u8 binary[] = {'a', 0, '\n', 255};
  size_t length = stdout_append(out, binary, sizeof(binary), false, false);
  assert(length == sizeof(binary) + strlen(EOL));
  assert(memcmp(out, binary, sizeof(binary)) == 0);
  assert(memcmp(out + sizeof(binary), EOL, strlen(EOL)) == 0);
  length = stdout_append(out, binary, sizeof(binary), false, true);
  assert(length == strlen("$HEX[61000aff]" EOL));
  assert(memcmp(out, "$HEX[61000aff]" EOL, length) == 0);
  const u8 utf8[] = {0xc3, 0xa9};
  assert(stdout_append(out, utf8, 2, false, true) == 2 + strlen(EOL));
  assert(memcmp(out, utf8, 2) == 0);
  length = stdout_append(out, utf8, 2, true, true);
  assert(memcmp(out, "$HEX[c3a9]" EOL, length) == 0);
  const u8 literal[] = "$HEX[61]";
  length = stdout_append(out, literal, sizeof(literal) - 1, false, false);
  assert(memcmp(out, literal, sizeof(literal) - 1) == 0);
  assert(length == sizeof(literal) - 1 + strlen(EOL));
  return 0;
}
'''
        self.compile_run(program, ("src/convert.c",))
        self.assertGreaterEqual(source.count("stdout_append ("), 3)
        self.assertIn("out.autohex = user_options->stdout_autohex;", source)
        self.assertIn("out->autohex", source)

    def test_shooter_runtime_controls(self):
        source = (ROOT / "src" / "thread.c").read_text(encoding="utf-8")
        program = PRELUDE + r'''
static double elapsed;
#define hc_timer_set(timer) ((void)(timer))
#define hc_timer_get(timer) ((void)(timer), elapsed)
'''
        for name in ("SuspendRuntime", "ResumeRuntime", "LowerRuntime"):
            program += extract(source, name) + "\n"
        program += r'''
int main(void) {
  status_ctx_t *status = calloc(1, sizeof(*status));
  user_options_t options = {0};
  hashcat_ctx_t ctx = {0};
  ctx.status_ctx = status; ctx.user_options = &options;
  assert(SuspendRuntime(&ctx) == 0 && status->runtime_status == STATUS_PAUSED);
  elapsed = 1200;
  assert(ResumeRuntime(&ctx) == 0 && status->runtime_status == STATUS_RUNNING);
  assert(status->msec_runtime_paused == 1200);
  assert(LowerRuntime(&ctx) == -1);
  options.runtime = 60;
  for (int i = 1; i <= 100; i++) assert(LowerRuntime(&ctx) == i);
  assert(status->msec_runtime_lowered == 60000);
  assert(LowerRuntime(&ctx) == -1);
  free(status);
  return 0;
}
'''
        self.compile_run(program)

    @unittest.skipUnless(os.name == "nt", "Windows thread handle ownership")
    def test_windows_wait_and_join_close_handles(self):
        self.compile_run(PRELUDE + r'''
#include "thread.h"
static DWORD WINAPI callback(LPVOID arg) { (void)arg; return 0; }
int main(void) {
  HANDLE threads[2];
  for (int i = 0; i < 2; i++) {
    threads[i] = CreateThread(NULL, 0, callback, NULL, 0, NULL);
    assert(threads[i] != NULL);
  }
  hc_thread_wait(2, threads);
  DWORD flags;
  for (int i = 0; i < 2; i++) {
    assert(!GetHandleInformation(threads[i], &flags));
    assert(GetLastError() == ERROR_INVALID_HANDLE);
  }
  HANDLE joined = CreateThread(NULL, 0, callback, NULL, 0, NULL);
  hc_thread_join(joined);
  assert(!GetHandleInformation(joined, &flags));
  assert(GetLastError() == ERROR_INVALID_HANDLE);
  return 0;
}
''')

    def test_restore_execute_guard_and_rejected_stdout_commit(self):
        source = (ROOT / "src" / "hashcat.c").read_text(encoding="utf-8")
        execute = extract(source, "hashcat_session_execute")
        self.assertLess(execute.index("restore_ctx->print_only"), execute.index("logfile_generate_topid"))
        source = (ROOT / "src" / "backend.c").read_text(encoding="utf-8")
        for name in ("run_cracker_salt_major", "run_cracker_amp_major"):
            body = extract(source, name)
            self.assertIn("process_stdout (hashcat_ctx, device_param, 0)", body)
            self.assertIn("device_param->stdout_batch_complete = ", body)

    def test_local_wait_callers_do_not_close_joined_handles_again(self):
        source = (ROOT / "src" / "stdout.c").read_text()
        self.assertNotIn("CloseHandle (worker->thread)", source)
        source = (ROOT / "src" / "feeds" / "shooter_seekdb.c").read_text()
        self.assertNotIn("CloseHandle (threads[", source)

    def test_preserved_modules_initialize_new_abi_callbacks(self):
        template = (ROOT / "src" / "modules" / "module_00000.c").read_text()
        fields = set(re.findall(r"module_ctx->(module_\w+)\s*=", template))
        for path in (ROOT / "src" / "modules").glob("*"):
            if path.suffix not in (".c", ".h"):
                continue
            source = path.read_text()
            if "module_ctx->module_context_size" not in source:
                continue
            initialized = set(re.findall(r"module_ctx->(module_\w+)\s*=", source))
            self.assertFalse(fields - initialized, f"{path.name}: {fields - initialized}")

    def test_profile_startup_preserves_stage_and_pipeline_flags(self):
        source = (ROOT / "src" / "backend.c").read_text()
        startup = extract(source, "backend_ctx_init")
        enable = re.search(r"  pipe_enable \([^\n]+", startup)[0]
        configure = re.search(r"  pipe_profile_configure \([^\n]+", startup)[0]
        self.assertLess(startup.index(enable), startup.index(configure))
        program = PRELUDE + """
static bool g_pipe_flag, g_pipe_json, shooter_pipe_enabled, shooter_pipe_json;
"""
        program += extract(source, "pipe_enable") + "\n"
        program += extract(source, "pipe_profile_configure") + "\n"
        program += "static void initialize(hashcat_ctx_t *hashcat_ctx) {\n"
        program += enable + "\n" + configure + "\n}\n"
        program += r'''
int main(void) {
  user_options_t options = {0};
  hashcat_ctx_t ctx = {0}; ctx.user_options = &options;
  options.stage_profile_json = true;
  pipe_profile_configure(true, true);
  initialize(&ctx);
  assert(g_pipe_flag && shooter_pipe_enabled && shooter_pipe_json && !g_pipe_json);
  options.pipeline_stats = true; options.json = true;
  initialize(&ctx);
  assert(g_pipe_flag && g_pipe_json && shooter_pipe_enabled);
  options.stage_profile_json = false;
  initialize(&ctx);
  assert(g_pipe_flag && g_pipe_json && !shooter_pipe_enabled);
  options.pipeline_stats = false; options.json = false;
  initialize(&ctx);
  assert(!g_pipe_flag && !g_pipe_json && !shooter_pipe_enabled);
  return 0;
}
'''
        self.compile_run(program)

    @unittest.skipUnless(os.name == "nt", "Windows plugin ABI")
    def test_built_legacy_pcfg_order_and_seek(self):
        plugin = ROOT / "feeds" / "feed_shooter_pcfg.dll"
        if not plugin.exists():
            self.skipTest("build feed_shooter_pcfg.dll first")
        program = PRELUDE + '#include "feed.h"\n'
        program += "static const char *plugin_path = " + json.dumps(str(plugin)) + ";\n"
        program += r'''
int main(void) {
  FILE *model = fopen("standard-compat-model.pcfg", "wb");
  assert(model);
  fputs("SHOOTER-PCFG\t1\nT\tL1\t0\t61\nT\tL1\t10\t62\n"
        "T\tD1\t0\t30\nT\tD1\t1\t31\nS\t\t0\tL1,D1\n", model);
  fclose(model);
  HMODULE dll = LoadLibraryA(plugin_path);
  assert(dll);
  const int *version = (const int *)(void *)GetProcAddress(dll, "GENERIC_PLUGIN_VERSION");
  assert(version && *version == 800);
  GENERIC_GLOBAL_INIT init = (GENERIC_GLOBAL_INIT)(void *)GetProcAddress(dll, "global_init");
  GENERIC_GLOBAL_TERM term = (GENERIC_GLOBAL_TERM)(void *)GetProcAddress(dll, "global_term");
  GENERIC_GLOBAL_KEYSPACE count = (GENERIC_GLOBAL_KEYSPACE)(void *)GetProcAddress(dll, "global_keyspace");
  GENERIC_THREAD_INIT begin = (GENERIC_THREAD_INIT)(void *)GetProcAddress(dll, "thread_init");
  GENERIC_THREAD_TERM end = (GENERIC_THREAD_TERM)(void *)GetProcAddress(dll, "thread_term");
  GENERIC_THREAD_NEXT next = (GENERIC_THREAD_NEXT)(void *)GetProcAddress(dll, "thread_next");
  GENERIC_THREAD_SEEK seek = (GENERIC_THREAD_SEEK)(void *)GetProcAddress(dll, "thread_seek");
  assert(init && term && count && begin && end && next && seek);
  generic_global_ctx_t global = {0};
  generic_thread_ctx_t thread = {0};
  generic_thread_ctx_t *threads[] = {&thread};
  char *work[] = {"pcfg", "standard-compat-model.pcfg"};
  global.workc = 2; global.workv = work;
  assert(init(&global, threads, NULL));
  assert(count(&global, threads, NULL) == 4);
  assert(begin(&global, &thread));
  const char *expected[] = {"a0", "a1", "b0", "b1"};
  u8 candidate[256];
  for (int i = 0; i < 4; i++) {
    assert(next(&global, &thread, candidate, sizeof(candidate)) == 2);
    assert(memcmp(candidate, expected[i], 2) == 0);
  }
  assert(next(&global, &thread, candidate, sizeof(candidate)) == GENERIC_RC_EOF);
  assert(seek(&global, &thread, 2));
  assert(next(&global, &thread, candidate, sizeof(candidate)) == 2);
  assert(memcmp(candidate, "b0", 2) == 0);
  end(&global, &thread);
  term(&global, threads, NULL);
  FreeLibrary(dll);
  return 0;
}
'''
        self.compile_run(program)

    def test_cold_profile_snapshot_survives_backend_destruction(self):
        source = (ROOT / "src" / "backend.c").read_text()
        self.assertIn("pipe_profile_snapshot (hashcat_ctx);", extract(source, "backend_ctx_devices_destroy"))
        program = PRELUDE + r'''
#include <inttypes.h>
static bool shooter_pipe_enabled = true, shooter_pipe_json = true;
size_t event_log_info(hashcat_ctx_t *ctx, const char *fmt, ...) {
  (void)ctx; (void)fmt; return 0;
}
'''
        program += extract(source, "pipe_profile_snapshot") + "\n"
        program += extract(source, "pipe_profile_report") + r'''
int main(void) {
  hashcat_ctx_t ctx = {0};
  backend_ctx_t *backend = calloc(1, sizeof(*backend));
  hc_device_param_t *devices = calloc(2, sizeof(*devices));
  backend->devices_param = devices;
  ctx.backend_ctx = backend;
  backend->backend_devices_cnt = 2;
  backend->devices_param[0].pipe_msec[PIPE_FEED] = 3;
  backend->devices_param[0].pipe_msec[PIPE_INIT] = 4;
  backend->devices_param[0].pipe_cands = 60;
  backend->devices_param[0].pipe_launches = 1;
  backend->devices_param[1].pipe_msec[PIPE_COPY] = 5;
  backend->devices_param[1].pipe_cands = 40;
  backend->devices_param[1].pipe_launches = 1;
  pipe_profile_snapshot(&ctx);
  pipe_profile_snapshot(&ctx);
  assert(ctx.pipe_profile_candidates == 100 && ctx.pipe_profile_launches == 2);
  assert(backend->devices_param[0].pipe_msec[PIPE_FEED] == 0);
  memset(backend, 0, sizeof(*backend));
  pipe_profile_report(&ctx, 1234);
  assert(ctx.pipe_profile_candidates == 0 && ctx.pipe_profile_launches == 0);
  backend->backend_devices_cnt = 1;
  backend->devices_param = devices;
  backend->devices_param[0].pipe_cands = 7;
  backend->devices_param[0].pipe_launches = 1;
  backend->devices_param[0].pipe_msec[PIPE_COPY] = 8;
  pipe_profile_report(&ctx, 2345);
  free(devices);
  free(backend);
  return 0;
}
'''
        reports = [json.loads(line) for line in self.compile_run(program).splitlines()]
        self.assertEqual(reports[0]["candidates"], 100)
        self.assertEqual(reports[0]["launches"], 2)
        self.assertEqual(reports[0]["stages_ms"]["feed"], 3)
        self.assertEqual(reports[0]["stages_ms"]["init"], 4)
        self.assertEqual(reports[0]["stages_ms"]["copy"], 5)
        self.assertEqual(reports[1]["candidates"], 7)
        self.assertEqual(reports[1]["stages_ms"]["feed"], 0)

    def test_restore_queue_disk_round_trip_uses_reviewed_argv(self):
        archive = ROOT / "obj" / "combined.NATIVE.a"
        if not archive.exists():
            self.skipTest("build obj/combined.NATIVE.a first")
        source = (ROOT / "src" / "restore.c").read_text()
        program = PRELUDE + r'''
#include "restore.h"
#include "filehandling.h"
#include "memory.h"
#include <stdarg.h>
static int check_restore_cwd(hashcat_ctx_t *ctx, bool change) {
  (void)ctx; assert(!change); return 0;
}
size_t event_log_error(hashcat_ctx_t *ctx, const char *fmt, ...) {
  (void)ctx; va_list args; va_start(args, fmt); vfprintf(stderr, fmt, args);
  va_end(args); abort(); return 0;
}
'''
        program += extract(source, "write_restore") + "\n"
        program += extract(source, "read_restore") + r'''
int main(void) {
  hashcat_ctx_t ctx = {0};
  mask_ctx_t mask = {0};
  straight_ctx_t straight = {0};
  restore_ctx_t restore = {0};
  restore_data_t data = {0};
  user_options_t options = {0};
  status_ctx_t *status = calloc(1, sizeof(*status));
  ctx.mask_ctx = &mask; ctx.straight_ctx = &straight;
  ctx.restore_ctx = &restore; ctx.user_options = &options; ctx.status_ctx = status;
  restore.enabled = true; restore.rd = &data;
  restore.new_restore_file = "queue.restore";
  restore.eff_restore_file = "queue.restore";
  char *saved_argv[] = {"hashcat", "--multi-hash-modes=0,1000,22000", "original.hash"};
  char *reviewed_argv[] = {"hashcat", "--restore-position", "--multi-hash-modes=0,1000,22000", "reviewed.hash"};
  data.version = RESTORE_VERSION_CUR;
  data.argc = 3; data.argv = saved_argv;
  strcpy(data.cwd, ".");
  options.multi_hash_modes_pos = 2;
  status->words_cur = 123;
  mask.masks_pos = 4; straight.dicts_pos = 5;
  assert(write_restore(&ctx) == 0);
  assert(data.multi_hash_modes_pos == 0 && data.words_cur == 0);
  restore.argc = 4; restore.argv = reviewed_argv;
  assert(read_restore(&ctx, false, false) == 0);
  assert(data.multi_hash_modes_pos == 2 && data.words_cur == 123);
  assert(data.masks_pos == 4 && data.dicts_pos == 5);
  assert(data.argc == 4 && data.argv == reviewed_argv && !restore.rd_argv_owned);
  FILE *file = fopen("queue.restore", "r+b");
  assert(file); assert(fseek(file, (long)sizeof(restore_data_t), SEEK_SET) == 0);
  assert(fputc(0, file) != EOF); fclose(file);
  assert(read_restore(&ctx, false, false) == 0);
  assert(data.argc == 4 && data.argv == reviewed_argv && data.multi_hash_modes_pos == 2);
  options.stdout_flag = true; options.multi_hash_modes_pos = 1;
  restore.stdout_committed_words = 456;
  restore.stdout_output_size = 789;
  restore.stdout_output_size_valid = true;
  assert(write_restore(&ctx) == 0);
  assert(read_restore(&ctx, false, false) == 0);
  assert(data.multi_hash_modes_pos == 1 && data.words_cur == 456);
  assert(data.stdout_output_size == 789 && (data.stdout_flags & RESTORE_DATA_STDOUT_FILE));
  free(status);
  return 0;
}
'''
        self.compile_run(program, ("obj/combined.NATIVE.a",))

    def test_generated_aliases_include_existing_native_replacements(self):
        modules = ROOT / "src" / "modules"
        for path in modules.glob("module_e*.c"):
            for included in re.findall(r'#include "(module_\d+\.c)"', path.read_text()):
                self.assertTrue((modules / included).exists(), f"{path.name}: {included}")

    @unittest.skipUnless(os.name == "nt", "Windows native plugin imports")
    def test_all_built_bridge_and_feed_imports_without_backend_initialization(self):
        for directory, prefix, entry in (
            ("bridges", "bridge", "bridge_init"),
            ("feeds", "feed", "global_init"),
        ):
            sources = list((ROOT / "src" / directory).glob(f"{prefix}_*.c"))
            binaries = [ROOT / directory / f"{source.stem}.dll" for source in sources]
            if directory == "feeds":
                binaries += [ROOT / "feeds" / f"rust_{manifest.parent.name}.dll"
                             for manifest in (ROOT / "Rust" / "feeds").glob("*/Cargo.toml")]
            if not all(path.exists() for path in binaries):
                self.skipTest("build all native bridges and feeds first")
            for path in binaries:
                library = ctypes.WinDLL(str(path))
                self.assertTrue(getattr(library, entry), path.name)
                if directory == "feeds":
                    self.assertEqual(ctypes.c_int.in_dll(library, "GENERIC_PLUGIN_VERSION").value, 800)
                    for symbol in ("global_term", "global_keyspace", "thread_init",
                                   "thread_term", "thread_next", "thread_seek"):
                        self.assertTrue(getattr(library, symbol), f"{path.name}: {symbol}")
        for manifest in (ROOT / "Rust" / "bridges").glob("*/Cargo.toml"):
            path = ROOT / "bridges" / "subs" / f"{manifest.parent.name}.dll"
            if not path.exists():
                self.skipTest("build all native Rust bridge libraries first")
            library = ctypes.WinDLL(str(path))
            for symbol in ("get_info", "global_init", "global_term", "thread_init",
                           "thread_term", "kernel_loop", "new_context", "drop_context"):
                self.assertTrue(getattr(library, symbol), f"{path.name}: {symbol}")


if __name__ == "__main__":
    unittest.main()
