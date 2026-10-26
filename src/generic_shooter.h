/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "filehandling.h"

static bool generic_shooter_pcfg (const generic_ctx_t *generic_ctx)
{
  if (generic_ctx->workc != 2) return false;

  const char *name = generic_ctx->workv[0];

  for (const char *p = name; *p != 0; p++)
  {
    if ((*p == '/') || (*p == '\\')) name = p + 1;
  }

  if ((strcmp (name, "pcfg") != 0)
   && (strcmp (name, "feed_pcfg.dll") != 0)
   && (strcmp (name, "feed_pcfg.so") != 0)) return false;

  HCFILE fp;

  if (hc_fopen (&fp, generic_ctx->workv[1], "rb") == false) return false;

  char line[4096];
  bool shooter = false;

  while (hc_feof (&fp) == false)
  {
    const size_t len = fgetl (&fp, line, sizeof (line));

    if ((len == 0) || (line[0] == '#')) continue;

    shooter = (strcmp (line, "SHOOTER-PCFG\t1") == 0);

    break;
  }

  hc_fclose (&fp);

  return shooter;
}

static bool generic_shooter_wordlist (const generic_ctx_t *generic_ctx)
{
  if (generic_ctx->workc < 2) return false;

  if (strcmp (generic_ctx->workv[0], "wordlist") != 0) return false;

  for (int i = 1; i < generic_ctx->workc; i++)
  {
    const char *path = generic_ctx->workv[i];

    if (hc_path_is_file (path) == false) return false;
    if (hc_path_is_compressed (path) == true) return false;
  }

  return true;
}
