/* C entry points for the Rust host. Lean objects never leave this file:
 * requests and responses cross the boundary as UTF-8 byte strings. */
#include <lean/lean.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SHIM_API __attribute__((visibility("default")))

extern lean_object *initialize_policydemo_PolicyHost(uint8_t builtin);
extern lean_object *policy_handle(lean_object *request);

/* 0 = not started, 1 = ready, -1 = initialization failed */
static int g_state = 0;

SHIM_API uint32_t policy_shim_abi(void) { return 1; }

/* Runs the module initializers once; call from the thread that makes every later call. */
SHIM_API int32_t policy_shim_init(void) {
  if (g_state != 0) return g_state == 1 ? 0 : -1;
  /* Set before the initializers run: a panic would otherwise return a default value and go on. */
  lean_set_exit_on_panic(true);
  lean_object *res = initialize_policydemo_PolicyHost(1);
  if (!lean_io_result_is_ok(res)) {
    lean_io_result_show_error(res);
    lean_dec(res);
    g_state = -1;
    return -1;
  }
  lean_dec_ref(res);
  lean_init_task_manager();
  lean_io_mark_end_initialization();
  g_state = 1;
  return 0;
}

/* On success *out holds a malloc'd NUL-terminated response; release it with policy_shim_free. */
SHIM_API int32_t policy_shim_call(const char *req, size_t len, char **out, size_t *out_len) {
  if (g_state != 1 || req == NULL || out == NULL || out_len == NULL) return -2;
  *out = NULL;
  *out_len = 0;
  lean_object *res = policy_handle(lean_mk_string_from_bytes(req, len));
  if (!lean_io_result_is_ok(res)) {
    lean_io_result_show_error(res);
    lean_dec(res);
    return -3;
  }
  lean_object *s = lean_io_result_get_value(res);
  size_t n = lean_string_size(s) - 1;
  char *buf = (char *)malloc(n + 1);
  if (buf == NULL) {
    lean_dec(res);
    return -4;
  }
  memcpy(buf, lean_string_cstr(s), n);
  buf[n] = '\0';
  lean_dec(res);
  *out = buf;
  *out_len = n;
  return 0;
}

SHIM_API void policy_shim_free(char *p) { free(p); }
