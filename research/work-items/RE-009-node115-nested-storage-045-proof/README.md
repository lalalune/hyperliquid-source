# RE-009 #3910 · Checkpoint restore caller placement on Linux x86-64 #115

Initial test base `9db3ecb8aeb997a60d0e196669550811521923cf`. Static ELF virtual addresses.
Boat synced to `91fcc29cc492e69603a187bfca572386dc39fd7f` before commit. Replay on that base uses the registered equal count and recomputes every difference because the catalogue dropped raw_difference_offsets.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the storage restore caller's marker and sidecar paths be placed independently
of its target operands? This packet adds only the verifier, offline result, this
note and their manifest. The coordinator can consider the 13 fields in
[offline.log](offline.log) for the existing
`node115-fp-storage-restore-dispatch-44681e0` row. No new window or gate.

## Measurement

The registered Wave 4 Rust rebuild at [0x44681e0,0x4468b62) already agrees on
2,141/2,434 bytes. All 293 differences fall in 74 remaining relocation fields.
13 predictions agree on all 52 bytes, one previously equal. This would give
**2,192/2,434** (+51), leaving 242 differences in the remaining 61 fields.
No bytes are patched or masked in the comparison. No new Rust was compiled
for placement. The raw baseline remains unchanged.

* [Wave 4](../RE-009-i3910-storage-relocations-wave4/comparison.json)
  supplies the pinned placed.bin slice and pending fields.
  [Restore probe](../RE-009-node115-restore-mode-dispatch/records.json)
  supplies ELF field order, symbol names, kinds and addends. Only those
  compiler inputs enter prediction. Prior destination, site, resolved,
  target hex and literal values are excluded. Prior research already traced
  these calls. The advance is independently computing the missing fields.
* The log lists actual CIE-linked PC-relative FDEs checked from .eh_frame
  using the index as a locator, with registered body digests verified.
  Six disjoint registered peers supply semantic destinations by unique
  non-twin label. The mapping from probe symbols to roles is an inference
  from [hub.rs](../RE-009-node115-restore-mode-dispatch/hub.rs) and
  [files.rs](../RE-009-node115-restore-mode-dispatch/files.rs).
  Peer registrations are assumptions about function roles, including
  the descriptor destructor from the same probe. Helper byte identity
  is outside this claim. For example the probe is_file is 221 bytes
  while the registered helper is 291.
* Type 9 uses the unique aligned .got slot with RELATIVE addend equal
  to the peer start. Type 4 uses the direct peer entry. For type 2 the
  two anonymous symbol roles are assigned from the probe's dest and side
  format expressions. Encode an argument, length-prefixed suffix and zero
  terminator and require one .rodata hit per template. All predictions
  use S + A - P with A = -4. Numeric Display has two slots and the slash
  template has ten hits. Neither is selected.
* Capstone x86-64 detail mode decodes 513 instructions. From entry the
  verifier follows both outcomes of other conditional jumps, stops at
  UD2 and collects only RET paths, assuming calls return normally.
  TEST/branch pairs at 0x44682e6, 0x44684b1 and 0x44685ac stand for mode,
  marker and sidecar. The log records C for directory copy preparation,
  M for marker construction, F for regular-file test, S for sidecar copy,
  H for height writer and P for the descriptor transfer block. C and S
  use existing probe symbols and remain unplaced here. The unwind drop
  at 0x4468b4f is checked separately from returning paths.
* All eight Boolean assignments agree with the success projection in
  [checkpoint-plan](../../../src/node115-owned-db-open/checkpoint-plan/src/lib.rs).
  In particular the marker test and source sidecar test resolve through
  the same slot. Only 101 reaches S. The path-present input represents
  a regular shard completion marker, not mere directory existence.
  The child is a standalone model with no dependency edge in the parent's
  manifest. No production call to this Rust crate is established.
  CFG traversal assumes the predicate bindings from the
  [lifecycle analysis](../RE-009-node115-checkpoint-lifecycle/README.md).
  It does not prove filesystem effects, successful publication or unwinding.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0.
Use the materialized #115 FDE index. Each corrupt control flips one bit in
a different actual displacement after authentication and requires rejection
at that field by the operand comparator.

```sh
make doctor
make verify
p=research/work-items/RE-009-node115-nested-storage-045-proof
python3 -B "$p/check.py" >work/045replay
cmp "$p/offline.log" work/045replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=$PWD/work/045cargo cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-owned-db-open/checkpoint-plan/Cargo.toml
```

Doctor passed. Verify exited 2 before packet creation and again on this
base with an unrelated verify_packets digest mismatch for
`../../../src/exchange/src/perp_trade_limits.rs`. Both child tests passed.
No captured program ran. Next seek independent peer evidence distinguishing
the numeric formatter slots. No registry, shared implementation or CI changes.
