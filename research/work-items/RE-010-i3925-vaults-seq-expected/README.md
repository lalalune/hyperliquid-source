# RE-010 #3925 | VaultRelationship JSON sequences and Expected::fmt

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 01977902f9. Which of three byte-identical Rust visit_seq
objects has the right call targets? Can its two instances and three
formatter instances be placed using references outside all five bodies?

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Linux x86-64. Use fresh output
directories. Static only. Neither the target nor the build output runs.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-seq-expected
d=research/work-items/RE-001-i3925-vaults-relationship-json
for dir in "$p" "$d" research/work-items/RE-010-i3925-vaults-seed-json; do
  (cd "$dir" && sha256sum -c MANIFEST.sha256)
done
out=$PWD/work/v73
export CARGO_INCREMENTAL=0
for i in 1 2; do
    export SAVE=$out/b$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p alt_trading_json_w2_bin --bin alt_trading_json_w2_bin \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 5 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc \
        -Clinker="$PWD/research/work-items/RE-010-i3925-vaults-seed-json/link.sh"
    ln "$out/tmp$i/release/alt_trading_json_w2_bin" "$SAVE/../alt_trading_json_w2_bin"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/replay.log"
cmp "$p/offline.log" "$out/replay.log"
make fde-index
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_vaults_relationship_json_115.py tests/test_foundation_fde_twins_115.py tests/test_harness_rematch_115.py
```

The existing MIT relationship-json harness supplies l/src/trackers.rs,
Cargo.lock and serde_json 1.0.152. Its release profile uses ThinLTO, four
codegen units, opt-level 3 and overflow checks. The seed-json linker
wrapper preserves compiler objects. Use --write for evidence generation,
--register for existing entries via vaults_registry_i3925, then make
catalogue. The original rematch and FDE twin rows remain in prior_candidate.

## Evidence

ELF virtual addresses, exclusive ends. Both builds agree on the linked
ELF hash, source bytes, symbol bindings and frame records. object.bin
contains one 226-byte visitor and one 25-byte formatter. placed.bin
contains the five results in table order. records.json carries the
relocation offsets, bindings, helper comparisons and raw unwind bytes.

| Range | External reference | Raw bytes before / after |
|---|---|---|
| 0x2863eb0..0x2863f92 | call 0x1ed4067 | 201 / 226 |
| 0x4445600..0x44456e2 | call 0x4073947 | 201 / 226 |
| 0x292dd30..0x292dd49 | 0x643bb58 + 24 | 21 / 25 |
| 0x44dc290..0x44dc2a9 | 0x6488c60 + 24 | 21 / 25 |
| 0x4d9c2d0..0x4d9c2e9 | 0x649ad18 + 24 | 21 / 25 |

The JSON visit_seq calls has_next_element twice and passes the decoded
tag to the content seed. At +186 and +207 it loads the same expected
type table on the two short-sequence paths. The first supplies zero to
invalid_length, the second supplies one. Error paths store 3 in the
first result word. The formatter loads a method at +24 from the output
writer's own table and tail-jumps with a 40-byte literal.

## Implementation and comparison

The three visit_seq symbols agree before linking. One reaches a
2736-byte seed. Of the two reaching 3391-byte seeds only one calls
the object already reproduced by RE-010-i3925-vaults-seed-json.
Both 3391-byte seed hashes are retained in offline.log. The selected
reader's Expected table resolves through a dynamic relative relocation
to the 25-byte Rust Expected::fmt. This supplies a typed alternative
to the older generic formatter comparison.

The placement rules use prior observations of #115. The checker zeroes
all five ranges before applying them. The JSON callers 0x1ed3f10 and
0x40737f0 also reach 2816-byte map readers. The maps supply the content
seed directly and the tag reader through a 535-byte callee. The unique
303-byte helper sharing the map's 102-byte peek_error and the unique
82-byte helper sharing its 134-byte error callee supply the other calls.
All eight direct helper instances agree outside their own object fields.
No extra helper coverage is counted.

The regional pairing with MessagePack readers 0x2863fa0, 0x44453d0
and 0x4d63120 is a layout inference. Each has two references to one
table with words 0, 0, 1 and a relative method relocation. The first
two JSON callers use distinct tables 0x64256d0 and 0x6480b80 with
the same respective methods. Substituting these tables fails raw
comparison. The sole .rodata occurrence of
`adjacently tagged enum VaultRelationship` is at 0x7d0aac.

Only four-byte PC32 and PLT32 fields are masked in the object check.
Each initially zero field receives destination minus field VA minus
four. Final comparison uses no masks. Complete STT_FUNC lengths agree
with .text FDEs. CIEs and FDEs match after placing the back-reference
and initial PC. No LSDA. Each placed body has one full FDE hit.
One-byte shifts, truncation, single-bit changes at each non-field byte
and displaced destinations fail. Mutations confined to relocation
bytes survive masking and change the raw body.

## Results and limitations

465 to 527 equal bytes (+62) across five existing disjoint windows.
No new intervals or gate change. No original build graph, proof of
transitive helper identity, complete writer vtable dispatch or closed
component denominator. Next check the tag readers' own references to
the three variant names and their error paths.
