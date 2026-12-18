# RE-001 #3929 · Buffered SetBole and GasAuctionChange visitors

Static Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ac8cc8bcb8. Five empty-attribution FDEs from
RE-001-node115-fde-residual-ledger-s3. Action-wire. No gate change.

## Evidence

### VoteGlobalAction DD

All addresses are ELF VAs and ends are exclusive. The VoteGlobalAction
visitor at 0x4689590 calls 0x3941840 which reaches 0x468fbd0. Index 77
in the name table at 0x6491fa8 is DD. Entry 77 in the switch at
0x7d4b24 lands at 0x468990c. The block calls 0x3b29b80 at 0x468992e,
which calls 0x397e390 at 0x3b29b90. That decoder calls the complete
visitor at 0x46805a0..0x4681221 from 0x397e54c.

The MessagePack visitor calls 0x394c9e0 for variant selection. It reaches 0x46831b0
via 0x394ca2e. The 18 entries at 0x6491878 read e, r, b, btp, P, Ps,
mu, f, t, dp, du, pmv, pma, pmu, rl, mbs, adl and ri. The visitor
uses a 19-entry jump table at 0x7d401c including the error arm.
The six named-field arrays verified against the probe follow.

| Variant | Fields VA | Keys | Struct reader |
|---|---|---|---|
| r | 0x6491688 | t l y b s ub us Mp mp | 0x3ae57b0 |
| btp | 0x6491718 | t p P c | 0x3aff1a0 |
| t | 0x6491758 | u a | 0x3abe560 |
| rl | 0x6491778 | pmdl pmln pmbm ubgln ubglm ubuln ubulm | 0x3ace6f0 |
| adl | 0x64917e8 | t w | 0x3b025c0 |
| ri | 0x6491808 | t s | 0x3ab30f0 |

The JSON VoteGlobalAction visitor at 0x4684ce0 calls 0x3944f40,
which calls 0x468f3a0. At 0x468f7bb this references the same DD table.
Entry 77 at switch base 0x7d45cc lands at 0x4685093. The call at
0x46850b7 goes through 0x3b280a0 to 0x39741c0. It calls the JSON visitor
at 0x4681230..0x46818bd from 0x397437b. The variant selector at
0x39467f0 calls 0x4682fd0, which references 0x6491878 at 0x46830fc.
Its caller at 0x4681230 uses switch table 0x7d4068. The JSON visitor
uses the same six field arrays in the same order of declaration.
In the table above, the corresponding JSON readers from top to bottom are
0x3b1ace0, 0x3adac40, 0x3aeb6a0, 0x3ab6c10, 0x3acfc10 and 0x3b185a0.
The JSON numeric paths call 0x3a9c250 for pmv, pma and mbs, and
0x3a9ffd0 for pmu. Its f path calls 0x3a9c8b0.

This agrees with the SetBole wire structure in
src/node115-alt-trading-action-deserialize/src/vote_global.rs.
The application enum supplies the generated Visitor implementation.
The b arm copies three words from an option result at 0x4680853.
The pmv, pma and mbs paths use 0x3aa6ca0, pmu uses 0x3a9f8f0
and f uses 0x3a9d880. All five pass the 11 bytes Unvalidated at
0x7db279. The pmv, pma and mbs payloads move a full word. The probe
models b as an optional wrapped string and the three numeric payloads as wrapped
usize values. Earlier Option<u64> and u32 witnesses emitted 3186 bytes
and shorter moves. The exact payload types, scale, nested layout and
address representation remain open.

### VoteGlobalAction F

Entry 30 of 0x6491fa8 is F. The selector tables above land at
0x46862b6 (JSON) and 0x468aaa3 (MessagePack). Both pass two for the
tuple length. The following complete caller paths reach the readers.

| Error type | Call site | Tuple helper | Inner decoder | Call site | Visitor range |
|---|---|---|---|---|---|
| JSON | 0x46862dd | 0x3aabc20 | 0x3984db0 | 0x3984f6b | 0x4684850..0x46849a3 |
| MessagePack | 0x468aaca | 0x3aa99d0 | 0x397b4b0 | 0x397b66c | 0x46849b0..0x4684b8b |

In the JSON selector 0x3946ac0 the comparison at 0x3946b22 sends
D to 0x3946c0d (clear r12d) and E to 0x3946c05 (set r12b to one).
MessagePack selector 0x394baf0 does the same with al at 0x394bc60.
The expected tags at 0x6491f88 are D and E. Each visitor sends index
zero through unit handling, accepting a bare D, unit content or an empty
map. Index one requires content. Both readers pass the 22 bytes
GasAuctionChangeParams at 0x7db576 and the four field names d, s, i, m
at 0x64928c8 to deserialize_struct (0x3a200c0 and 0x39aef60).

These observations contradict the reversed D(payload), E declaration in
src/node115-alt-trading-action-deserialize/src/vote_global.rs at the
reference commit. They independently confirm the tag order reported
for the writers in RE-010-node115-gas-auction-change. The probe adopts
that packet's inferred wrapped integers for the fields. Numeric field
semantics remain open here. The JSON and MessagePack struct helpers
measure 3204 vs 2997 and 3520 vs 3782 bytes, respectively. Boundary tests
exercise D and E with absent, wrong and present payloads and check the
inferred field rules separately. The shared decoder is unchanged.

A negative build reversing only the D/E payload association yielded
335 vs 339 and 469 vs 475 bytes. reversed.txt records the start VA,
object length, target length and full unlinked object bytes for each
rejected candidate. Neither is registered.

### Unvalidated forwarder

The complete FDE 0x469ab30..0x469ab41 loads the same Unvalidated name,
passes length 11 and jumps to 0x3a9ffd0. The JSON SetBole pmu path
calls that reader directly at 0x4681676. Require the forwarding
Deserialize implementation in the object to reference the identical
newtype reader symbol as that pmu call. This distinguishes the witness
from other 17-byte functions with indistinguishable instruction bytes.
All 17 one-bit controls are checked. The exact inner Rust type is inferred.

The call at 0x3b1813b is in 0x3b179b0. Four calls at 0x3b30359,
0x3b304fb, 0x3b33a5e and 0x3b384b7 are inside 0x3b2db30, the
SpotDeployAction JSON visitor identified by RE-005-i3912-decoders-unit-layouts.
Allocation is action-wire for the application wrapper. The underlying
serde reader has a separate comparison in RE-002-node115-deps-wave-newtypes.
No credit here for that callee or the four call sites inside SpotDeployAction.

## Comparison and limitations

Two clean builds agree on all four visitors and the forwarder. Zero raw-equal,
five relocation-qualified, zero unmatched within this selection.

| Visitor and error type | Extent | Raw equal bytes | Stable equal bytes | Fields |
|---|---:|---:|---:|---:|
| DD rmp_serde | 3201 | 2741 | 2741/2741 | 115 |
| DD serde_json | 1677 | 1487 | 1485/1485 | 48 |
| F serde_json | 339 | 299 | 299/299 | 10 |
| F rmp_serde | 475 | 423 | 423/423 | 13 |
| Unvalidated serde_json | 17 | 9 | 9/9 | 2 |
| Total | 5709 | 4959 | 4957/4957 | 188 |

Only four-byte object PC32, PLT32 or GOTPCREL operands with addend -4
are masked. The unmodified compiler bodies are in bodies.bin.
census.json contains target bytes, differences, the full mask lists,
destinations, available helper sizes, switch and key evidence.
For each SetBole body all 19 switch offsets agree with object table relocations.
All 26 field strings and lengths agree through their data relocations,
including section-relative references into pooled strings.
The unexpected value formatter slot 0x64dfed0 resolves to 0x5c4f380.
JSON invalid_type uses 0x64e0900 resolving to 0x5c54bd0.
Vtable sizes, alignment and target method pointers are checked. CIE and
CFA agree, no LSDA. Short frames and five individual stable byte
corruptions per visitor fail. Mutating each masked operand passes masking
but fails destination checks.

Helper bodies remain separate. SetBole MessagePack and JSON variant selectors
measure 416 vs 426 and 422 vs 708 bytes respectively. The option readers
measure 780 vs 248 and 447 vs 481. Nested calls, vtable method identity
and final linkage remain open. At 16 final codegen units and import limit
50 the SetBole JSON body was 1872 bytes with numeric newtype handling inlined.
At limit 38 that body was 1615 bytes with bool out of line. Two units
at 38 retained inline bool and outlined newtype for the same Rust source.
Next resolve the numeric newtype helpers, both 14 bytes short per format.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and rustc 1.95.0. Locked offline serde 1.0.229, rmp-serde 1.3.0,
serde_json 1.0.157. Release opt-level 3, overflow checks on, ThinLTO,
16 dependency codegen units, 2 final units, -Csave-temps and final-crate
-Cllvm-args=-import-instr-limit=38. This is a probe setting.
Tests execute only the independent probe and exercise all bare SetBole tags,
bool versus integer, signed and unsigned boundaries and unknown fields.

```sh
p=research/work-items/RE-001-node115-set-bole-content
d=$(mktemp -d work/bole.XXXXXX)
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/test"
python3 "$p/census.py" "$d" --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

For initial capture add --write to census.py. Run register.py --register
and make catalogue to register in fp-action-wire.

For the payload reversal control continue from the same root with a
fresh directory. The Rust tests describe the positive shape only.

```sh
mkdir "$d/reversed"
cp -r "$p/probe" "$d/reversed/"
sed -i '/^        D,$/s/D,/D(GasAuctionChangeParams),/; /^        E(GasAuctionChangeParams),$/s/E(GasAuctionChangeParams),/E,/' "$d/reversed/probe/src/main.rs"
CARGO_TARGET_DIR="$PWD/$d/control" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked -j2 --release --manifest-path "$d/reversed/probe/Cargo.toml" -- -Ccodegen-units=2 -Cllvm-args=-import-instr-limit=38
PYTHONPATH="$p" python3 -B - "$d/control" "$p/reversed.txt" <<'PYTHON'
import sys
from pathlib import Path
from census import objects
rows = {}
for name, code, ops, _ in objects(Path(sys.argv[1])):
    if "GasAuctionChange$GT$..deserialize..__Visitor" in name and "10visit_enum17h" in name:
        va, n = (0x46849b0,475) if any("rmp_serde" in s for _,_,_,s in ops) else (0x4684850,339)
        assert va not in rows and len(code) != n
        rows[va] = f"{va:#x} {len(code)} {n} {code.hex()}"
assert sorted(rows.values()) == sorted(Path(sys.argv[2]).read_text().splitlines())
PYTHON
```
