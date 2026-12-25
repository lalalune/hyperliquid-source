# RE-009 #3923 · Digest support by membership count

Component `abci`, Linux x86-64 #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `435cc5d468`. Static only. Does the second support test in the
digest candidate path compile to the complete function at 0x2738c80?

## Observations

Indexed FDE 0xd51284 covers [0x2738c80,0x2738e7f), 511 bytes in ELF VA coordinates.
The call at 0x28a9f99 belongs to 0x28a9db0, after collection of 20-byte keys at
0x28a9f8b. The [support study](../RE-017-node115-digest-support-gate/README.md)
establishes this path after the first weighted predicate. The [inventory](../RE-009-node115-abci-inventory-v2/inventory.tsv)
lists this function as a lead. The component map puts the matching
`src/node115-digest-support-gate` logic in ABCI. This allocation follows the
digest consumer. The generic helper's original module remains unknown.

The ordered zero test at 0x2738c9b..0x2738ca1 accepts both signed zeros before
iteration. The loop compares 20 bytes and adds one per match with checked overflow.
The final load from [rbx+16] supplies the total. At 0x2738e55..0x2738e5d the
predicate is strictly greater than the binary64 product. Unordered results fail.
[boundary.rs](boundary.rs) models two valid BTreeSets, using the eligible set's
stored length and a reference to its reference. This does not establish the
original source types, a validated fraction range or malformed-tree behavior.

## Comparison

The [raw STT_FUNC](bodies.bin) agrees on 487/511 bytes and 487/487 outside the
compiler's six four-byte RELA fields. [census.json](census.json) retains the two
frames, raw differences, fields, data and destinations. The CIE and CFI compare
equal with no personality or LSDA. No vtable is evident in these operands.

| Field offset | Binding checked against #115 |
|---|---|
| +0x87 | memcmp import at 0x64dfb50 |
| +0xb1 | B-tree iterator step 0x2387b20 |
| +0x196, +0x1a2 | 8 and 16 bytes of conversion constants at 0x451210 and 0x450170 |
| +0x1f5 | 0x643b488, equal relocated core path, accum.rs 204:1 |
| +0x1fb | addition overflow via 0x64df520 to 0x1681da0 |

The placement test uses captured addresses. The isolated build gives
502 bytes for the iterator versus 534 in the target. The imported comparison
and panic implementations are outside this result. All 487 single-byte mutations,
six redirected operands and both wrong lengths are rejected per build.

The second pair of builds retains a missing-member collector alongside the
predicate and uses six codegen units. This context comes from the two
[prune callers](../RE-009-i3923-hash-signature-prune-115/README.md) at
0x28ac490 and 0x28aced0, which use a collector at 0x2383db0. No byte match
is claimed for the collector. The predicate bytes remain identical, and its
actual +0xb1 relocation now names a matching iterator. [iterator.json](iterator.json)
records 518/534 raw and 518/518 fixed bytes at [0x2387b20,0x2387d36).
The four operands bind two navigate.rs Locations (534:47 and 161:36,
including path bytes) and two panic edges via 0x64df830 to 0x1680c10.
The CIE, CFI and two LSDA entries agree using the repository personality
mapping. Each redirected operand fails the target check. This extends the
call evidence without adding a second window for rust-alloc's existing
`node115-w20-sysroot-mono-2387b20`. The compiler context is experimental.

Among 56 FDEs of this length, three match outside these fields. Only this one
is registered. The [consensus caller](../RE-008-node115-stake-count-gate/README.md)
uses 0x2738a80. The other hit, 0x58c0aa0, is outside this lane. A filter/count
trial using a borrowed closure produced 511 bytes but moved the eligible pointer
load ahead of the iterator stores, giving 432 raw matches. Mapping each copied
key to a usize and summing reproduced the ordering. A move filter also matched,
so the machine code does not select a unique Rust expression.

## Reproduce

Run from the repository root. [run.sh](run.sh) builds into two fresh directories
with rustc 1.95.0, checked overflow, opt-level 3, ThinLTO, eight codegen units
and import limit 65 for the isolated build. The second pair adds `--cfg prune`
and changes the unit count to six. The three local Rust tests cover the last key byte, multilevel
trees, signed zeros, NaN, infinities and equality versus the next lower threshold.
[offline.log](offline.log) records those results and the two-build comparison.
Only independent code is executed.

```sh
p=research/work-items/RE-009-node115-abci-support-count
bash "$p/run.sh" > work/support-count.log
diff -u "$p/offline.log" work/support-count.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-017-node115-digest-support-gate/verify.py --target artifacts/node/115/hl-node
CARGO_TARGET_DIR="$PWD/work/support-count-target" cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-digest-support-gate/Cargo.toml
```

The earlier verifier passed four FDEs, 825 instructions, 34 facts and six
controls. All six component tests passed. Initial registration runs
`bash "$p/register.sh"` then `make catalogue` after staging the packet.
No gate change. Next compare the missing-member collector and the insertions
that call the support predicate.
