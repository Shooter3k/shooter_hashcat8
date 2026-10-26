/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_GENERIC_H
#define HC_GENERIC_H

#include "feed.h"

#if defined (HC_CORE_BUILD)
#include "feed_ctx.h"

void generic_ctx_base_round_close (hashcat_ctx_t *hashcat_ctx);
bool generic_ctx_wordlists_active (const hashcat_ctx_t *hashcat_ctx);
void generic_ctx_wordlists_destroy (hashcat_ctx_t *hashcat_ctx);
int generic_wordlist_keyspace (hashcat_ctx_t *hashcat_ctx, const char *path, u64 *keyspace);
#endif

#endif // HC_GENERIC_H
