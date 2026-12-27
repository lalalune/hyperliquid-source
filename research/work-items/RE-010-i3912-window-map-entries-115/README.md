# RE-010 #3912 · Window keys and pretty JSON map entries

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source at 779746e9db8. Static object comparison only.

## Question and result

Do the two 573-byte writers place the right keys **and** call the right
implementations of `SerializeMap::serialize_entry`? Both writers use
`n` then `m`. The [existing serializer](../../../src/node115-alt-trading-action-serialize/src/vote_global.rs)
already has these names. Its `Plain<u64>` model generates a different
252-byte entry for `n` in this build. Using `usize` for that field in
the scratch copy reproduces the two 258-byte entries for both writers.

| Writer | +91 n | +104 entry | +130 m | +146 entry |
| --- | --- | --- | --- | --- |
| 0x28e6ed0 | 0x5fe81b | 0x259bc50 | 0x5feb5d | 0x258e550 |
| 0x53af860 | 0x9247cd | 0x50877d0 | 0x9247d1 | 0x508ba60 |

Offsets point to four-byte displacements. The [pretty vote packet](../RE-005-i3912-pretty-vote-variants/README.md)
traces the optional `qqq` payload through 0x512d500 to the second writer.
The paired [reader](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs)
maps `Qqq_` to optional `EvmEscrowLimits` with `n: TokenNumber`, a
[usize newtype](../../../src/node115-alt-trading-action-deserialize/src/types.rs).
This motivates the experiment. It does not establish the original Rust
declaration or equivalence for other formats. The shared model stays intact.

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3912-window-map-entries-115
bash "$p/build.sh" work/window-replay
python3 -B "$p/verify.py" --build work/window-replay --controls
python3 -B "$p/verify.py" --controls
python3 -B -m unittest tests.test_i3912_window_map_entries_115
```

Use an unused output directory. The [build](build.sh) uses the pretty
vote harness configuration, three codegen units, rustc 1.95.0 (59807616e),
LLVM 22.1.2, locked offline dependencies and an inert linker. It keeps
objects for the original, usize and renamed variants. No executable is run.
The [export](objects.json) holds full unlinked code, relocation fields and
referents for all three builds. The export order follows direct calls by
full symbol within each build. Indices distinguish instantiations before
removing compiler hash suffixes. The [log](offline.log) gives each target
address and its corresponding object index.

Each copy reaches eight FDE extents including the writer. Across both
copies 5,236 of 5,716 bytes agree raw and all 5,204 bytes outside 128
object relocation fields agree. All 50 direct calls lead to the matching
same-build body. These include the unsigned u64 formatter, serialize_key,
string escaping, reserve and finish_grow. The check validates 16 literal
references. The 48 external symbol references and 14 composite data
references remain unverified. No new byte registration, unwind comparison,
owner assignment or identity gate is claimed here.

The plain control fails at the first entry extent. Renaming both fields to
`a` and `o` leaves the writer bytes unchanged and fails both key checks.
The replay also rejects modified code, an incorrect second key and a
misdirected entry in each copy.
