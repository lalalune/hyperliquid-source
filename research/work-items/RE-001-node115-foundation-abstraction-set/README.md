# RE-001 #3906 · AbstractionKind in a JSON ordered set

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Which variants take values, and how does the map at 0x3740f20
compare them? Reference c4898211e5. Both rows use whole .eh_frame FDEs
and equal-length post-ThinLTO STT_FUNCs.

| Caller site | Callee extent | Inferred operation | Raw equal | Outside relocation fields |
|---|---|---|---:|---:|
| 0x374108f | [0x3fbcba0,0x3fbcfcb) | serde_json deserialize_seq for BTreeSet | 956/1067 | 955/955 |
| 0x3fbcccc | [0x3c2ba70,0x3c2be1a) | derived AbstractionKind Deserialize | 850/938 | 838/838 |

## Observations and interpretation

Both paths through the enum call the [known tag readers](../RE-015-abstraction-kind-callers-115)
0x3fbb170 and 0x3f7f820. They call 0x3bdd5e0 at 0x3fbb239 and 0x3f7f8cf.
All three bodies qualify separately in this build. The seven pointer/length
pairs at 0x6476120 agree with the compiled names. This extends the
[tag comparison](../RE-015-abstraction-kind-codec-115) to the payloads.
The enum follows the exchange allocation of its tag visitor. The sequence
reader is a foundation vendored-crates instance.

The two eight-entry signed rel32 tables at 0x7b385c and 0x7b387c are
replayed against object label relocations, including the error arms.
Bare Perp, Spot, Token and Pdi route to +0x301, where the descriptor
0x647dd78 says "newtype variant" and invalid_type uses GOT 0x64e0900.
Their object paths enter +0x108, +0x1db, +0x179 and +0x1a1 respectively.
All four call 0x3ef3110, which matches the 389-byte unsigned u64 visitor.
ActivateDexAbstraction, ActivateUnifiedAccount and AllBoleTokens enter
+0x150, +0x206 and +0x2b8 on the object path. All three call the 298-byte
unit reader at 0x3fd2750. These observations support four single-value
variants followed by three unit variants. The local wrapper names and
the retained map and event consumers are probe choices.

The set compares the four data-bearing arms through 0x7bf9f8. All entries
point to +0x1c0. The signed Pdi control still passes the 938-byte masked
enum test but substitutes deserialize_i64 at field +0x1a5. Its 1067-byte
sequence first differs at +0x173, and its fourth table arm selects +0x173.
The other three agree. The unsigned build also matches the insertion
helper 0x3710120 and the sequence formatter 0x38db620 through 0x647de38.

## Method and limits

Two independent builds agree on 16 local objects. bodies.bin preserves
the two unlinked bodies. census.json records hashes, raw differences, call
bindings, masks and exception tables. offline.log records the replay.
Only 53 four-byte PC32, PLT32 and GOTPCREL fields are excluded. The
addend is -4 except +28 at enum +0xfb for the second jump table. Each
single-bit displacement mutation survives masking and fails binding.
A one-byte shift and opcode corruption both fail. CIE and FDE checks
exclude personality, CIE reference, initial PC and LSDA pointer, with
separate checks of the personality slot and exception bytes.

The retained User and CValidator callers both reach the right call offset
but first differ at +0xb1. The key type remains open here. Error helpers
at 0x3ef1a90 and 0x3ef3450 have lengths 207/102 and 207/71. BTreeMap
cleanup 0x392d9f0 differs at 14 unmasked bytes starting at +0x43 despite
equal 849-byte lengths. File paths differ, with read.rs line 597 vs 570.
No extra helper credit, raw-identical body, transitive vtable or unwind
placement claim, or component gate change.

## Replay

From the repository root, fresh directories, Linux x86-64, rustc 1.95.0,
Python 3.12, pyelftools 0.33, Capstone 5, GNU c++filt. The MIT map harness
adapts [the EVM rows probe](../RE-001-node115-foundation-json-evm-user-rows)
and the payload model draws on [the locus sets](../RE-001-node115-locus-sets-27d7d30).
Use locked offline dependencies and at most five build jobs. No binaries run.

```bash
export CARGO_BUILD_JOBS=5
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-abstraction-set
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" work/abs75$i work/deps75$i
done
bash "$p/build.sh" work/abs75c work/deps75a control
python3 -B "$p/rebuild.py" work/abs75{a,b,c} >work/loc75.log
cmp "$p/offline.log" work/loc75.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Capture uses rebuild.py --write, census.py --register and make catalogue.
