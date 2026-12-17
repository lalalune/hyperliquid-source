/* SPDX-License-Identifier: MIT
 * Compile-only layout/initializer probe; jemalloc headers retain BSD-2-Clause.
 */
#include "jemalloc/internal/jemalloc_preamble.h"
#include "jemalloc/internal/jemalloc_internal_includes.h"
#include <stddef.h>
const tsd_t w16_initializer = TSD_INITIALIZER;
#define FIELD(n) offsetof(tsd_t, TSD_MANGLE(n))
const unsigned long w16_layout[] = {
 sizeof(tsd_t), _Alignof(tsd_t),
 FIELD(arena_decay_ticker), FIELD(arena_decay_ticker) + offsetof(ticker_geom_t, nticks),
 FIELD(sec_shard), FIELD(binshards),
 FIELD(rtree_ctx) + offsetof(rtree_ctx_t, cache),
 FIELD(rtree_ctx) + offsetof(rtree_ctx_t, l2_cache),
 sizeof(rtree_ctx_cache_elm_t), RTREE_CTX_NCACHE, RTREE_CTX_NCACHE_L2,
 offsetof(tsd_t, state), sizeof(((tsd_t *)0)->state), tsd_state_uninitialized,
 RTREE_LEAFKEY_INVALID
};
