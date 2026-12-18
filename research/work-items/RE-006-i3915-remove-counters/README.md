# RE-006 #3915 orderbook counter removals

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `92966d3548`. This probe
asks which decrements the code-10 condition controls, how zero is handled,
and which event tag each caller uses. Four complete FDEs remain unmatched.
No registry or gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33, run the following offline checks.

```sh
d=research/work-items/RE-006-i3915-remove-counters
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j3 --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/i5-test
python3 "$d/compare.py" >work/remove-replay.log
diff -u "$d/offline.log" work/remove-replay.log
objdump -Mintel -d --start-address=0x5913430 --stop-address=0x5913d6a artifacts/node/115/hl-node
```

Only compiled Rust tests and static ELF readers run. The comparison builds
two fresh objects per configuration with the same four dependency inlining
hints as RE-006-i3915-insert-counters. It applies the hints to temporary
copies of the vendored sources under work/. Cargo uses locked path inputs,
ThinLTO, two codegen units, checked overflow, release staticlib, PIE codegen,
save-temps and an LLVM inline threshold of 80. The second configuration adds
`-Cllvm-args=-jump-threading-threshold=0`. The third keeps that option
and sets CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1. These options are experiments.
The original build settings remain unknown.

## Evidence

All addresses are ELF VAs and ends are exclusive. The table reports the
state offset of the first map, the last call's ESI argument and both complete
STT_FUNC lengths. The replay checks ten direct call sites by decoding from
the starts of six caller FDEs. See offline.log for callers, FDEs, full body
hashes, direct calls and object RELA offsets and kinds.

| Start | End | First map | Tag | Target | Baseline | Limited jump threading |
|---|---|---|---|---:|---:|---:|
| 0x5913430 | 0x591367a | 0x968 | 1 | 586 | 492 | 584 |
| 0x5913680 | 0x59138c7 | 0x14d8 | 0 | 583 | 489 | 581 |
| 0x59138d0 | 0x5913b17 | 0x968 | 0 | 583 | 489 | 581 |
| 0x5913b20 | 0x5913d6a | 0x14d8 | 1 | 586 | 492 | 584 |

In all four targets, relative to the start of the function, the return
pointer from the call at +0xb9 supplies a qword at +0x20. A zero skips
the decrement and store. The comparison at +0xce tests all 64 bits of
RCX saved in R12 against 10. Inequality jumps to +0x1d2. Equality
selects a second zero-guarded decrement at first map offset +0x100
and a call to 0x4dc85c0 on first map offset +0xd0. Only a returned
dword of 1 enters the update.

The two paths to the count load use a non-null node plus 8 plus eight
times the index, or a wrapped 32-byte row plus 24. Both zero before
decrement and zero after decrement reach the call at +0x19c to
0x4da8ba0. Larger values reach the store at +0x1cf. Two unsigned
index checks at +0x148 and +0x1a3 guard reading and writing the
wrapped row. RELATIVE pointers at 0x649cbf0 and 0x649cc08 identify
`base/src/l1_map/entry.rs` at 60:13 and 64:17. Both paths use
`Out of bounds access` and GOT slot 0x64df770 resolving to 0x1680bd0.
The first edge also appears in RE-001-node115-loc-edge-591389c.

The common tail at +0x1d2 uses first map offset +0x90, calls
0x4dc7110 and 0x4da51e0, then passes the result, tag and saved RDX
to 0x51d4750. All four FDEs have no LSDA.

At 0x51d4750 the callee keeps RSI and RDX in R14 and RBX. Equal
tags at most 3 index the relative jump table at 0x91dd80. All four
entries land at 0x51d47e1, which compares the second qword as unsigned.
Larger equal tags return 1 directly via 0x51d48f0. This supports the
projection of four payload variants and a unit variant. The table
alone cannot establish the number of unit variants.

## Implementation and comparison

The Rust projection infers IndexMap entry/default from the same first
three callees as the insertion pair. It models the secondary counter with
the shared L1Map, occupied removal on old count 0 or 1, and an event
set in another L1Map. The names, complete state, event type, comparison
semantics and meanings of the tags and code 10 remain hypotheses. The
orderbook attribution follows the insertion pair and cancellation callers.
Tests cover vacant rows, 0, 1, 2, u64::MAX, both map representations,
both layouts, equal payloads with different tags, and nonmatching codes
including 266. Seven tests passed including three shared map tests.

Both builds of each configuration agree on the bodies and relocation
records. The baseline merges the two bounds failures. Limiting jump
threading preserves both calls to expect_failed and their separate
location relocations. Both two-unit probes still test a byte against zero
instead of the observed dword against one. The first call is at +0x3d
versus +0x37 and the removal call is at +0x186 versus +0x19c in
the second configuration. The two-byte length difference does not
measure byte similarity. The replay rejects eleven target corruptions
or incorrect assumptions per FDE and two object corruptions per build configuration
per FDE, plus two helper controls, 70 in total.

With one codegen unit the four functions have precisely the target
lengths. The first hash call now starts at +0x37, as in #115. The
next call starts at +0x81 instead of +0x76 and removal at +0x188
instead of +0x19c. Each full body differs in 364 bytes. Of those,
314 lie outside the fourteen four-byte relocation fields. The
non-relocation counts only diagnose divergence because the call
boundaries have already shifted. The log records the raw difference
bitmap with byte offset i in bit i % 8 of bitmap byte i / 8.

## Results and limitations

Four unmatched extents covering 2,338 target bytes. The four
length-aligned comparisons yield 882 equal bytes before placement.
There are zero raw-equal or relocation-qualified windows. No placement,
truncation, padding or registration. The static checks cover selected
instructions and caller edges. Helper equivalence, complete caller
coverage, CFI, data and whole-ELF identity remain open. Next isolate
the entry return ABI across a compilation unit boundary and compare
key copying before the hash and secondary entry calls.
