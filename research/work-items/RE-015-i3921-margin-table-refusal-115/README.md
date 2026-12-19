# RE-015 #3921: which #115 marginTable requests are refused, and what the client receives

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `7a9b049293`, which includes
  `RE-015-i3921-dex-refusal-115` (merged in #12656); this packet reuses its machine and its
  reading of the error reply. No reference source for the node code.
- Claim status: observation for the query results, the name bound and the result forwarding of
  the outer future (interpreted from #115 by `replay.py`); observation from static anchors for
  the future chain and the service's error test; observation for the info-api comparison.
- Scope included: request 34 (`marginTable`) from the service arm `0x2975a73` to the query
  `0x297c430`: the futures `0x2968470` (vtable `0x6441a28`), `0x29832c0` (`0x6443410`),
  `0x297a7d0` (`0x6442820`), the span wrapper `0x29b4ca0`, the closure `0x2a51d10`; the query with
  `PerpDexs::get_by_name` `0x446af70` and the custom-map search `0x4556c50`; the service's result
  test `0x29747b1..0x29747c2`. info-api change: the `marginTable` arm of `handler.rs`,
  `builtin_margin_table` and `FIRST_CUSTOM_MARGIN_TABLE_ID` in `response/extended.rs`.
- Scope excluded: the resolver `0x3c43150` and the view copy (stubbed here; the resolver was run
  from #115 by `RE-007-node115-margin-search-users`, section Q), the 200 body writer (covered by
  `RE-012-i11361-built-in-margin-tables` and the reply-bytes packets), the handler and reply
  conversion after service tag 0x39 (read in `RE-015-i3921-dex-refusal-115`), byte identity, and
  every progress gate. No byte window is registered.

## Why

`RE-007-node115-margin-search-users` emulated `0x297c430` with a stubbed name lookup and found the
0x16a miss for an id >= 50 absent from the custom map. `RE-012-i11361-built-in-margin-tables`
served the built-in tables in `src/hl-node` and noted that its 500 answers "do not establish the
native error response". info-api answered every `(dex, id)` it did not hold with 200 and an empty
table, for any DEX name. This packet establishes which requests #115 refuses and that each
refusal is answered like the DEX refusals of PR #12656: status 500, body `null`.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-margin-table-refusal-115
python3 "$p/verify.py"      # re-runs replay.py from #115, then the info-api test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` runs code from the pinned ELF through `tools/x86_115.py` with the machine, allocator
and registry model of `RE-015-i3921-dex-refusal-115/replay.py` (imported); the ELF is read as data
and never executed. Served: jemalloc `malloc`/`realloc`/`sdallocx`, libc `mem*` and `bcmp`.
Recording stubs: the resolver (GOT `0x64e6dc0`) and view copy (GOT `0x64e6dc8`) of the query's
hit path; the inner future's poll `0x29832c0` and destructor `0x29e2d90` when the outer poll runs.
Every name String must be freed exactly once with its capacity. Its stdout is
`observations.txt`; it writes `vectors.tsv` (55 rows).

## Evidence

All addresses are static VAs; instruction bytes are in `observations.txt`.

1. Query `0x297c430`, interpreted on four 0x510-byte registry rows: main (no name, row 0) with a
   custom map {50, 60} stored as a VecDeque whose ring wraps (cap 4, head 3); `abc` with
   {52, 55, 70, 80, 90} as a height-1 B-tree (word +0x30 = i64::MIN, root +0x38, height +0x40;
   node keys u32 at +0x2c8, len u16 at +0x2f6, edges at +0x2f8); `xyz` with an empty VecDeque;
   a further unnamed row. 5 names x 11 ids = 55 vectors:
   - names `nope` and 101 x `q`: outer `Err 0x156` (result word 0 = 1, `0x297c50b`). The query
     has no length bound of its own; the lookup refuses the name.
   - ids 0, 7, 49 on every known DEX: `Ok(Ok)`, the map is not read (`cmp $0x32` at `0x297c476`),
     the resolver is called with that DEX row and the id.
   - ids >= 50: `Ok(Ok)` exactly when the DEX's map holds the id (VecDeque through `0x4556c50`,
     B-tree inline at `0x297c565`); otherwise `Ok(Err 0x16a)` with the id at +0x14 and word 0 = 0.
   15 vectors answer `Ok(Ok)`, 40 fail (22 `Err 0x156`, 18 `0x16a`); all equal `model()`.
2. Outer future `0x2968470`, first poll: a name of 101 bytes is freed and the result is
   word 0 = 1, tag 0x158, without creating the inner future (`cmp $0x65; jb` at `0x29684b4`).
   A 100-byte name is moved into the inner future's 0x50-byte box with the id (77 at box +0x18);
   for an inner result `Ok(Ok)`, `Ok(Err 0x16a)` or `Err 0x156` the 128 output bytes equal the
   inner result, the box is dropped and freed, and the state byte becomes 1.
3. Chain and service test (static anchors and RELATIVE relocations): the service arm boxes the
   future with `0x2968330` and vtable `0x6441a28` (poll `0x2968470`); its inner vtables are
   `0x6443410` (poll `0x29832c0`) and `0x6442820` (poll `0x297a7d0`), each poll copying the
   128-byte result; `0x297a7d0` calls the span wrapper `0x29b4ca0`, which calls the closure
   `0x2a51d10` with its own output on both paths; the closure calls `0x297c430` (two sites) and
   copies the result to its output (`0x2a521ca`). The service (`0x2973c05`) loads result word 0
   and the tag, and jumps to the error join when `tag != 0x1a2` or the low byte of word 0 is set
   (`0x29747b5..0x29747c2`); the join stores output tag 0x39 (`0x29754f8`). Otherwise reply tag
   36. From tag 0x39 the handler `0x2e3ed10` answers status 500 with body `null`
   (`RE-015-i3921-dex-refusal-115`, evidence 3-4).

So every refusal (0x158, 0x156, 0x16a) is answered 500 `null`.

## Comparison with info-api

`src/info-api/tests/margin_table_refusal_115.rs` reads `vectors.tsv` and posts each request to
`InfoApiServer` with `perp_dexs = ["", "abc", "xyz"]` and the same custom ids stored as tables
(plus stored tables for `("", 7)` and `("abc", 49)`, which must not be returned): 40 failing
vectors equal `{status: 500, body: "null"}`, 15 accepted ones equal 200 with the stored table
(id >= 50) or the built-in table (id < 50: empty description; no tier for 0, else one tier
`"0.0"` with leverage = id, from `RE-007-node115-margin-search-users` and
`RE-012-i11361-built-in-margin-tables`). A registered 101-byte name is refused. Before this
change info-api disagreed on 46 of 55: the 40 failures were answered 200 with an empty table, and
ids 7 and 49 on the three DEXes were answered without their built-in tier (or with the stored
table). After it, 55/55 agree.

Two existing tests asserted the old behaviour and were changed: `extended_variants_and_router`
stored a custom table at id 7 (now 57, a custom id), and `handler_and_variants` expected 200 for
`id = u32::MAX` (now 500: parsed, then refused with 0x16a; still not 422).

Mutation controls: `replay.py` re-runs with five patched query/lookup instructions (id bound,
B-tree hit branch, VecDeque search result branch, miss tag, lookup length compare) and the outer
future's bound; each changes the vectors or fails the run (`observations.txt`). `controls.sh`
applies five source faults (no DEX refusal, missing id answered 200, stored table below 50,
bound 51, a tier for built-in 0); each fails the test.

## Unknown and limits

- The resolver and view copy are stubbed; the built-in and stored table contents come from the
  cited packets. The view copy for a stored table with tiers beyond what info-api stores
  (descriptions of custom tables) is not traced here.
- info-api has no per-DEX registry rows beyond names; a registered DEX whose registry is empty
  (no row 0) is not modelled.
- Only the first poll of `0x2968470` is interpreted; a Pending inner poll is not exercised.
- No gate change requested.
