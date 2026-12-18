# RE-010 #3925 | VaultRelationship JSON content seeds

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 9ec901fb6b. Can the two 3391-byte seeds compared by
RE-001-i3925-vaults-relationship-json be placed with both bodies hidden?
Scope is the two existing vaults-p01 windows only. Both keep the original
relocation-qualified candidate under prior_candidate.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, GCC 13.3.0 driver, Python 3.12.3, pyelftools 0.33 and
Capstone 5.0.7. Static analysis only. The unchanged Rust harness and
lock use serde_json 1.0.152, ThinLTO, four codegen units, opt-level 3
and overflow checks. link.sh saves the post-ThinLTO objects and forwards
the original arguments to cc. Use fresh output directories.

```sh
set -eu
p=$PWD/research/work-items/RE-010-i3925-vaults-seed-json
d=research/work-items/RE-001-i3925-vaults-relationship-json
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/vault-seed-json
export CARGO_INCREMENTAL=0
for i in 1 2; do
    export SAVE=$out/b$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p alt_trading_json_w2_bin --bin alt_trading_json_w2_bin \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 4 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc -Clinker="$p/link.sh"
    ln "$out/tmp$i/release/alt_trading_json_w2_bin" "$SAVE/../alt_trading_json_w2_bin"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/replay"
cmp "$p/offline.log" "$out/replay"
python3 -m pytest -q tests/test_vaults_relationship_json_115.py
```

Use --write to regenerate the object section, placements and records.
Use --register for tools/vaults_registry_i3925.py replacement, then
make catalogue. No captured binary or rebuilt harness was run.

## Observations

| Direct E8 in map visitor | ELF VA range | Object equal | Placed equal | Jump table |
|---|---|---:|---:|---|
| 0x286375e | [0x2867730, 0x286846f) | 3098 | 3391 | 0x5f83d0 |
| 0x444418e | [0x4447c70, 0x44489af) | 3101 | 3391 | 0x7ccb80 |

The two builds have identical ELF bytes. The earlier of two equal-size
VaultRelationship seed symbols reproduces the original object hash.
Masking only the four bytes at each ELF relocation gives two complete
.text FDE hits. The other symbol gives none. The unmasked placements
each have one hit. Full STT_FUNC and FDE lengths agree. The 33 table
entries compare to the compiled label offsets. CIE and FDE match after
placing the CIE distance, personality slot, start and LSDA pointer.
All 30 call-site records fit the extent and the LSDA compares for 188
bytes plus two following zeros. records.json stores raw table and unwind
bytes, helper sizes, target bindings, candidate references and slots.

## Inference and placement

check.py zeros both ranges before resolving any of the 37 symbols.
Its rules were developed with the prior census available. This is a
replay of layout hypotheses, not an independent prediction of the link.
The map visitors at 0x2863220 and 0x4443c50 call 199-byte buffered seeds
that reference VaultRelationship, Child and Normal. The maps supply
the key, ignore, error and formatting helpers. Each 1592-byte reader
shares its 102-byte error helper with its map. Its 206-byte IO drop
distinguishes the 246-byte result drops. Of two 103-byte drops using
that IO drop we select the one outside the 1592-byte reader's edges.
The 112-byte number visitor immediately before the error helper gives
the expected-type vtable. Its method points to the description
`struct variant VaultRelationship::Parent`.

Four 1304-byte and three 1351-byte sequence readers share the respective
error, tree drop, sequence end and position helpers. Exactly one per
group has no residual E8 references with the seeds erased. Among 12
childAddresses strings in .rodata, two have no residual RIP-relative
ModRM references. For the two overlapping eight-byte XOR comparisons
we use the closer of those two to the enum name. For error formatting
we use the nearest copy overall, also referenced by the 607-byte pretty
writer. These scans count byte patterns and can include non-instructions.
The source locations are matched by file suffix, line and column using
the corresponding map and 1592-byte reader. The full path lengths differ
in the harness.

All 76 fields use symbol VA plus addend minus field VA. Two addends
are +2 for the six-byte literal offset, all others are -4. No mask
remains after placement. Shifting, truncating, changing an opcode,
crossing the bindings, perturbing any destination or label and choosing
a different literal, sequence or error drop all fail the comparison.

## Results and limits

Two existing comparisons gain 583 equal bytes, from 6199 to 6782.
No new physical extent or gate credit. Of 22 Rust helpers, 18 lower
and 17 upper match outside relocations. deserialize_any, peek_error,
parse_str and error differ in length, as does the upper sequence reader
(1304 versus 1351). Allocator and unwind destinations are observed
bindings. Helper identity, full vtable closure, JSON fork provenance
and whole-component ownership remain open. The map comparison uses
seed references in its separate erasure check. These two checks do
not establish simultaneous placement. Next compare the 1592-byte
deserialize_any pair at 0x2942e20 and 0x44fefb0.
