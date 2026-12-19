# RE-001 #3914: sweep owner set 0x2a8ccc0 executed end to end on #115 bytes, with a Rust model

- Component ID: l1-shared (issue #3914, "Agent owner selection `0x2a8ccc0` (1,653 B) and callback `0x24e5f90`").
  Follows `RE-001-i3914-l1-shared-sweep-selection-exec` (callback only) and `RE-001-i3914-l1-shared-ownership-sweep-selection`
  (CFG reading of the caller chain).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `5de5e7f0fb`.
- Claim status: observation for the executed results (set contents and order, stored hashes, control bytes, index
  slots, thread-local key update, allocations freed). Naming the structures as rayon `collect_vec_list`
  (`LinkedList<Vec<_>>`), `indexmap::IndexSet<[u8; 20], RandomState>` and its `FromParallelIterator` is inference
  from the layouts, the SipHash constants and the matching public source (indexmap 2.x `rayon/set.rs`, rayon-core
  1.12.1, both only read from the local cargo cache). No gate change, no window registered.
- Scope included: the bodies listed below, executed together from the entry of `0x2a8ccc0`. Excluded: the dispatcher
  `0x2c32960` and the `0x4716880` lookup (fixtures; executed in earlier packets), rayon `join_context` `0x29587b0`
  and `in_worker_cold` `0x295a260` (hooks that run the two halves the target packed by nested execution of
  `0x29f97e0`), the allocator, `memset` and panic slots, std's lazy thread-local initialiser `0x26a0430`, and the
  caller `0x2bdf8f0` (only its call site is checked).

| FDE | Size | Role | Executed |
| --- | ---: | --- | ---: |
| `0x2a8ccc0..0x2a8d335` | 1,653 | owner-set builder | 342/383 |
| `0x29f97e0..0x29f9b67` | 903 | rayon bridge helper (split, fold leaf, list append) | 154/200 |
| `0x24e5f90..0x24e61af` | 543 | selection fold callback | 128/144 |
| `0x2e22350..0x2e223e8` | 152 | `LinkedList` push_back of a fold Vec | 33/46 |
| `0x2a34bd0..0x2a34d14` | 324 | hash table allocation with capacity | 86/90 |
| `0x26f61e0..0x26f6352` | 370 | IndexMap reserve | 19/94 |
| `0x26f07b0..0x26f0b41` | 913 | IndexMap insert_full | 140/225 |
| `0x5bbd780..0x5bbd791` | 17 | `&WORKER_THREAD_STATE` (`%fs:0 - 0x488`) | 3/3 |

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-owner-set-exec/verify.py   # about 2 min; compare with offline.log
(cd src/l1-shared && cargo +1.95.0 test --offline --locked --test owner_set_115)
bash research/work-items/RE-001-i3914-l1-shared-owner-set-exec/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-owner-set-exec && sha256sum -c MANIFEST.sha256)
```

verify.py reads the ELF only. It checks every FDE and body digest above, that `0x2be4066` (in `0x2bdf8f0`) is the
only `call rel32` site of `0x2a8ccc0` and no RELATIVE slot names it, that `0x2a8cd71` calls the bridge, the static
empty-table header at `0x644a810`, the overflow Location at `0x6448388` and the message at `0x602cfe`. It then runs
228 cases, compares each with an independent Python model (selection rule, first-occurrence dedup, SipHash-1-3,
hashbrown capacity and probing), runs 10 one-byte target mutants and checks records.json and the vector file for
drift (`--write` regenerates them). tools/x86_115.py has no segment-prefix decoding; verify.py wraps its decoder
locally to serve `%fs` operands from a heap page (no shared tooling change).

## Evidence

Entry (caller `0x2be4066`): RDI = out (9 words), RSI = the user map at exchange `+0x968` (entries pointer `+8`,
length `+0x10`, 0x60-byte rows), RDX = address of the old counter, RCX = exchange. Observed flow:

1. Splits = `max(num_threads, len == usize::MAX)`; `num_threads` is word `+0x208` of the registry reached through
   the worker state `+0x110` or, without a worker, the global-registry slot `0x64e4e70`. The bridge `0x29f97e0`
   is called with min 1. It splits while `len/2 >= 1` and splits remain (halved, or `max(splits/2, threads)` when
   migrated); each leaf folds its rows with `0x24e5f90` into a fresh Vec (cap 0, dangling 1) and, when non-empty,
   pushes it as one 0x28-byte list node `(cap, ptr, len, next, prev)`; joins link the left list's tail to the right
   list's head, so nodes stay in input order whatever order the halves ran in.
2. `0x2a8ccc0` sums the node lengths (checked add; overflow panics with Location `core/src/iter/traits/accum.rs:204:1`).
3. It reads the thread-local pair at `%fs:-0x450` (lazy-initialised through `0x26a0430` when the state byte at
   `-0x440` is 0), keeps `(k0, k1)` as the set hasher and stores `k0 + 1` back (wrapping).
4. Total 0: entries `(cap 0, ptr 8, len 0)` and the static empty table header from `0x644a810` (its control word is RELATIVE to
   `0x450150`, sixteen 0xFF bytes). Otherwise
   `0x2a34bd0(total)` allocates the table (`buckets = 4 / 8 / next_pow2(total*8/7)`, control bytes set to 0xFF) and
   the entries Vec gets capacity `total` at 32 bytes per entry `(hash, key[20])`.
5. Each node is popped and freed (0x28 bytes), `0x26f61e0` reserves `n` (empty set) or `(n+1)/2`, and every key is
   hashed inline with SipHash-1-3 over exactly its 20 bytes (one compression round per word, last word
   `key[16..20] | 20 << 56`, `v2 ^= 0xff`, three finalisation rounds) and inserted by `0x26f07b0`, which compares
   the 16+4 key bytes of each h2 match and appends only a new key. The node's buffer is then freed (`cap*20`).
   A node whose capacity word is `2^63` (the `Option<Vec>` niche) ends the walk and the remaining nodes are freed.
6. The 9-word IndexSet `(entries cap, ptr, len, ctrl, bucket_mask, growth_left, items, k0, k1)` is written to out;
   the caller passes it to the sweep slot `0x64e7908` at `0x2be4149`.

Vectors: 228 cases, 220 through the real bridge (4,609 rows, 0 to 64 per case; 0, 1, 2, 3, 4, 8, 16, 32 threads;
with and without a worker; 2,294 joins, 565 cold injections; left-first and right-first halves, migrated and not;
22 lazy key initialisations; `k0 = u64::MAX`; counters 40 and `u64::MAX`; repeated keys in 40 cases, 152 repeats dropped; a real
user map never holds repeats) and 8 with a synthetic list from a hooked bridge (empty list, empty Vec nodes, repeated keys
across nodes, the niche stop and the drop of the rest, the length-sum overflow and the table capacity overflow).
3 cases fail a `malloc`. Every successful case checks the set keys and order, each stored hash, the full control
byte array and index slots, mask and growth_left, the hasher words, the thread-local update, the call order of the
callback fixtures, and that exactly the two set allocations stay live (every node and fold buffer freed with its size).

Target-side controls (records.json `mutation_controls`; changed cases): length sum reads `+0x08` (218),
`incq` of k0 to `decq` (223), extend reserve `<<1` (160), hash tail word `+0x0c` (214), hash length byte 0x15
(214), finalisation `0xfe` (214), key stride 0x10 (214), list append `next` at `+0x20` (170), insert tail compare
`+0x0c` (37, the repeated-key cases), mirror control byte at `+0x00` (214).

Not executed (from records.json): landing pads and post-panic `ud2`/`jmp`; the entries-size overflow branch
`0x2a8ce2b` (unreachable here: any total `>= 2^59` already fails the table size check in `0x2a34bd0` with "Hash
table capacity overflow"); in `0x29f97e0` the empty-Vec-with-capacity free (the callback only grows on append), the
registry mismatch `in_worker_cross` path and the drop loop for a left list with a head but no tail; in `0x2e22350`
the push onto a non-empty list (each leaf pushes into a fresh list); the zero-capacity table path (never called with
0); the growth paths of `0x26f61e0` and `0x26f07b0` (reserve is always a no-op and no insert needs to grow, because
both the table and the entries were sized for the total before any insert).

## Implementation and comparison

`src/l1-shared/src/sweep_valuation.rs` (MIT, independent) adds `owner_set` (`select_owners`, then first-occurrence
dedup, order kept) and `owner_key_hash` (the inline SipHash-1-3). `src/l1-shared/tests/owner_set_115.rs` replays
the 217 successful bridge cases of `owner_set_vectors.tsv`: the set in order and every stored hash.
`rust_mutants.sh`: 9 of 9 one-rule mutants build and fail the test (keep last occurrence, no dedup, length byte,
no length byte, finalisation constant, four finalisation rounds, two compression rounds, word order, v2 key).

## Results and limitations

- The owner set the sweep receives is the user-map keys that pass `0x24e5f90`, in map order, without repeats, in
  an IndexSet with a fresh `RandomState`. Rayon's split shape and execution order do not change it.
- The set's table layout depends on the random keys, so only the order and membership are reconstructed as
  behaviour; the hash function is reproduced so the stored layout could be checked.
- Hooks are models: rayon join/cold injection, allocator, the thread-local initialiser, and the dispatcher and
  lookup fixtures. The global-registry/worker-state layouts used (`+0x110`, `+0x208`) are what the target reads.
- No byte identity, no window, no gate change.
- Next question: the sweep `0x3be7fc0` consumes this set; connect `owner_set` to `sweep_agents`
  (`src/node115-agent-erase-state`) and check the pair against the sweep packet's vectors.
