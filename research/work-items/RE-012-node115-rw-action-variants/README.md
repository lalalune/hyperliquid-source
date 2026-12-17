# RE-012 | Why is the #115 RW action closure 0x4772530 nine bytes shorter than the rebuild?

Network transport, Linux x86-64 node #115 only. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable was only read statically (objdump).

Status: partial. This packet localizes the extent gap; it does not close it
and registers no window. The registry window node115-fp-rw-observers-4772530
stays extent-mismatch.

## Observations (offline.log)

* Target 0x4772530..0x47729e3 is 1203 bytes, 289 normalized instructions,
  frame sub rsp,0x98. The current source
  (src/net-utils/src/rw_lock/profiles.rs, variant v1) rebuilds to 1212 bytes,
  290 instructions and the same frame through
  RE-012-node115-rw-observers/build.py.
* Calls, literals, loop shape and the drop order agree. The difference is
  register assignment at entry (target: action pointer in r14, output in rbp;
  rebuild: output in r14, action pointer spilled to the stack) and one
  duplicated block. In the rebuild the tree-descent miss edge (jb) reloads
  the capture pointer after the edge and gets its own copy of the access
  test (cmp byte [capture+0x58],0); the target reloads before the edge and
  joins the single access test. That block accounts for the 9 bytes.
* 20 further source variants (variants/, applied by run.py) were built.
  Lookup-helper rewrites (ta, tb, tc), unwrap_or/map_or/match spellings and
  arm order (wb, wc, we, wf, wh, wk, wl, wn) produce the identical 1212-byte
  body. Inlining the default into unwrap_or or unwrap_or_else (v3, v4, wi)
  reaches 1203 bytes but with frame 0xa8 and more differing lines (232 vs
  197), so the equal length is coincidental and not credited. An
  if access == Read select (wg) matches entry registers better (155 lines)
  but becomes a table load the target does not have (1225 bytes).

## Inference

The remaining gap is a greedy register-allocation outcome, not a missing
statement. The source change that flips it is unknown.

## Unknowns / next

Candidates not tried: attributes or block weights visible to the allocator
(cold paths, #[track_caller]), a different capture type for the action
argument, and the build partition (codegen units, LTO) for this closure.

## Replay

    d=$(mktemp -d)
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=$d/dep cargo +1.95.0 build --offline --release \
      --manifest-path research/work-items/RE-012-node115-lz4-timing/Cargo.toml --message-format=json > $d/a.json
    python3 -B research/work-items/RE-012-node115-rw-action-variants/run.py $d/a.json v1 wg wi

run.py restores profiles.rs after each run. diff_lines counts difflib
insertions plus deletions between normalized target and rebuild listings.
