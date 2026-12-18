# RE-001 #3906 · Numeric keys in five JSON object readers

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `55710c1d70`. Does the repository's
[SmallMap JSON visitor](../RE-001-node115-foundation-small-map-json-wave3/small_map/src/de.rs)
explain these unregistered visitors with a common 64-bit key reader?

Only 0x3749060 is new to the registry (468 bytes, 433 raw equal,
428/428 outside ten relocation fields). The other four were registered
by 0f2f8fb429 during review. Their independently reproduced bodies
and bindings remain in `prior_controls` without duplicate credit.

## Observations

Full ELF VAs, ends exclusive. The caller sites are E8 instructions in
the parent FDEs recorded in census.json. The stride comes from r9d in
the growth helper reached through each GOT slot, with r8d set to 8.

| Start | End | Caller site | Value reader | Builder | Stride |
|---|---|---|---|---|---:|
| 0x37337b0 | 0x37339c5 | 0x3c713b2 | 0x3f4afe0 | 0x3cbc260 | 72 |
| 0x37339d0 | 0x3733baa | 0x3c76082 | 0x3f4a3c0 | 0x3cbd370 | 184 |
| 0x3739290 | 0x3739459 | 0x3c807b2 | 0x3f49700 | 0x3cc4500 | 32 |
| 0x3749060 | 0x3749234 | 0x3c9ded2 | 0x3f497c0 | 0x3cc0590 | 56 |
| 0x3764280 | 0x37644a2 | 0x3c790f2 | 0x3f4a240 | 0x3cc46a0 | 80 |

All five call 0x3f479f0, 0x3f4ca70 and their respective value reader.
The builder failure path passes "duplicate key" at 0x79dce8 to 0x46f3240.
For the 184-byte row the target stores the key and a second word, then
copies 168 bytes via the register call at 0x3733a4a. The pointer load at
0x3733a13 reaches the memcpy import at 0x64df508. In contrast the 72-byte
case stores a 32-bit tag and copies the remaining 60 bytes inline.

## Implementation and comparison

A bare u64 key probe folded the key checks into a different helper.
`src/lib.rs` gives each value a transparent u64 key type with a phantom
marker, so the shared serde_json MapKey::deserialize_u64 call is visible.
The value layouts are representatives. The probe uses real Deserialize
implementations, separate Vec push users, and two visitor contexts as in
the Wave 3 probe. Cargo.lock uses local sources. The compiled programs
and the captured binary are never executed.

All five distinct compiler bodies matched twice over complete FDEs.
0 raw-equal windows, 5 relocation-qualified, 2,299 raw-equal bytes of
2,478, 2,274/2,274 equal outside 51 four-byte PC32, PLT32 and GOTPCREL
fields. bodies.bin is the untouched compiler output for those symbols.
census.json preserves raw differences, operand offsets, addends, types,
demangled names, destinations, FDE records and matching exception table
bytes. The replay checks the parent calls, growth strides, literal,
allocator and helper destinations, memcpy and _Unwind_Resume imports.
A changed opcode fails comparison. Flipping a masked displacement passes
byte comparison but fails the separate destination check.

The sixth visitor attempted, 0x375be10, measures 437 B against 436 B
for the three-u32 control. Wide has the same 474-byte extent as Large
but differs in nine unmasked bytes at 0x37339d0. The matching Six body
also fits 0x3758090 and 0x3758530 outside relocations. Each uses a
different value reader and builder, so both remain unregistered here.

## Limits and next step

The u64 interpretation is consistent with the generated call, yet the
out-of-line key helper in this build measures 175 B against 184 B at
0x3f4ca70. Helper identity, payload types, unwind CFI, vtables and linker
placement remain open. No gate changes. Next compare the result tag
and payload packing after 0x3f4bb00 in the rejected 0x375be10 reader.

## Reproduce

Linux x86-64, Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 CGUs,
Python 3.12.3, pyelftools 0.33, capstone 5.0.7, GNU c++filt 2.42.
From the repository root with fresh output directories, the replay prints
VA, probe, length, raw equality and equality outside relocation fields.

```sh
p=research/work-items/RE-001-node115-foundation-json-numeric-rows
bash "$p/build.sh" work/numclean1
bash "$p/build.sh" work/numclean2
python3 -B "$p/replay.py" work/numclean1 work/numclean2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration only, add `--write` to the replay, then run

```sh
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --register
make catalogue
make verify catalogue-check
```
