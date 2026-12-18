# RE-001 #3929 · VoteGlobalAction mode visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1b5e74fa7d. Partial action-wire identity evidence for four
empty-attribution FDEs in RE-001-node115-fde-residual-ledger-s3.
Static analysis only. No gate change.

## Evidence

All coordinates are ELF virtual addresses. Ends are exclusive.
The two outer paths are identifiable as VoteGlobalAction
through their registered decoders at 0x4689590 and 0x4684ce0 and the
134-case dispatch. The first calls 0x3941840 which calls 0x468fbd0.
The second calls 0x3944f40 which calls 0x468f3a0. Both selectors use
0x6491fa8. Entries 104 and 106 are kkk and mmm. The matching dispatch
tables at 0x7d4b24 and 0x7d45cc point into straight-line blocks ending
at the first call in each row. The wrappers call the buffered enum
decoders at offset 16. The last call is within that decoder.

| Tag | Error type | Outer call | Wrapper | Decoder | Last call | Visitor extent | Selector |
|---|---|---|---|---|---|---|---|
| kkk | rmp-serde | 0x468b1c6 | 0x3b29020 | 0x397a170 | 0x397a32c | 0x4683480..0x4683765 | 0x39442e0 |
| kkk | serde_json | 0x4686a1d | 0x3b2a1e0 | 0x397d860 | 0x397da1b | 0x4683770..0x468394f | 0x39521e0 |
| mmm | rmp-serde | 0x46897dc | 0x3b281e0 | 0x39711c0 | 0x397137c | 0x468d7c0..0x468daa5 | 0x394c670 |
| mmm | serde_json | 0x4684f54 | 0x3b28b10 | 0x397d520 | 0x397d6db | 0x468dcf0..0x468decf | 0x3941a00 |

All four selectors reference the string table e, n, t, m at 0x6491df8.
Each visitor switches through five relative slots (four variants and
error). The first three accept absent content, Unit or an empty map.
The fourth passes Unvalidated at 0x7db279 with length 11 to 0x3a9f8f0
or 0x3a9ffd0 and returns one payload word. Without a payload it expects
"newtype variant" at 0x6472af8. The MessagePack arm loads 0x44f07a
and calls 0x3046740. The JSON arm calls through 0x64e0900 to 0x5c54bd0.

These are serde-derived enum visitors for the application mode type.
The assignments agree with kkk and mmm in
src/node115-alt-trading-action-deserialize/src/vote_global.rs.
The probe gives the m value an explicit wrapper. Unsigned u64 is an
inference supported by the integer selector at 0x396f0f0, called from
0x3a9f91e and 0x3a9f935. The exact domain type remains open. The
JSON entries were undecided in RE-001-node115-vendored-crates-owner-evidence.
The compiled symbols implement the visitor generated for Mode itself.
The generic ContentDeserializer callers and helpers receive no new credit.

## Comparison and limits

Two distinct object bodies reproduce four disjoint complete FDEs.
Each 741-byte visitor matches 665 bytes raw and 665/665 outside
19 relocations. Each 479-byte visitor matches 431 raw and 431/431
outside 12 relocations. Total 2192/2440 raw and 2192/2192 stable,
four relocation-qualified windows and zero raw-equal. Each target is
counted once. Two clean builds reproduce bodies.bin and census.json,
which retain the unmodified bytes, hashes, difference offsets, masks,
caller paths, unwind bytes and resolved operands.

Only compiler PC32, PLT32 and GOTPCREL fields (four bytes, addend -4)
are masked. The verifier resolves every displacement, checks GOT slot
targets, follows the newtype diagnostic pointer and checks both
vtable layouts and method slots. All 20 switch offsets agree with object
table relocations relative to the function starts. CIE and CFA agree
without LSDA. The verifier rejects a short frame and five different
single-bit corruptions outside fields per window. A bit flip inside
each field passes masking but changes the resolved destination.

The probe takes function pointers to keep both arguments of wrapped.
That helper is a five-byte tail jump to deserialize_newtype_struct.
The node calls the corresponding serde bodies directly. The same-build
inner helpers are 173 vs 213 and 107 vs 121 bytes respectively.
The probe uses ThinLTO import limit 35. The default produced 697 and
462 bytes in the outlined experiment. No original build flags, full
helper identity, transitive vtable closure or final linkage are claimed.
The next step is to reproduce the two newtype helpers in the same build.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and rustc 1.95.0. Locked, offline vendored serde 1.0.229,
rmp-serde 1.3.0 and serde_json 1.0.157. Release opt-level 3, overflow
checks on, ThinLTO, 16 codegen units, -Csave-temps and final-crate
-Cllvm-args=-import-instr-limit=35. Only the independent probe tests
run. They cover the unit forms, both newtype representations, zero,
one, maximum u64, negative input, missing payload, case mismatch and
empty or multiple map entries for both error types.

```sh
p=research/work-items/RE-001-node115-vote-mode-visitors
d=$(mktemp -d work/mode.XXXXXX)
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/test"
python3 "$p/census.py" "$d" --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

For initial capture use --write on census.py, then register.py
--register and make catalogue. Registration adds only to fp-action-wire.
