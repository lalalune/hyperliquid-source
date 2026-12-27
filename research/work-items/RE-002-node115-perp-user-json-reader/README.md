# RE-002 #11389 · Recover the six-field UserState reader at 0x40bcb50

Foundation, dependency `vendored-crates`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses, exclusive ends.

## Result

What accounts for the remaining difference in the [p05 JSON harness](../RE-001-node115-vendored-p05-json-access/)
and the [later newtype study](../RE-008-staking-json-newtype-readers/)?
A non-optional time with a default and another tuple struct around the
daily volume map reproduce the entire 7,492-byte FDE at
`0x40bcb50..0x40be894` outside the compiler's relocation fields.
This is one serde_json 1.0.154 `deserialize_struct` instance over `StrRead`.
Only this dependency window is registered. The neighboring readers,
their callees and the [write side](../RE-002-node115-json-perp-user/)
receive no additional credit.

| Comparison | Observation |
| --- | --- |
| Complete object symbol and node FDE | 7,492 bytes each |
| Raw unlinked bytes equal | 7,091 / 7,492 |
| Equal outside ELF RELA fields | 7,072 / 7,072 |
| Fields | 62 PLT32, 17 GOTPCREL, 26 PC32, each 4 bytes with addend -4 |
| Unwind record and exception data | equal in both clean builds |

[records.json](records.json) has source and target body hashes, offsets,
compiled operands and resolved destinations. [bodies.bin](bodies.bin)
contains only the unlinked Rust output. No target bytes were inserted.

## Evidence

- The registered caller at 0x3f51050 reaches this function at 0x3f51305
  (`e8 46 b8 16 00`, displacement at +0x2b6). Its visitor table
  at 0x6481360 has size 0, alignment 1 and method 0x3c4d170. The method
  formats the 16 bytes `struct UserState` from 0x456830.
- At 0x40bcd1e the reader subtracts 0x44 from a one-byte key and compares
  with 0x31. All 50 entries of the table at 0x7c0ee4 agree with the
  compiled table. Six special arms and 44 paths to 0x40bcd36 account
  for the range. Each of the six duplicate-field paths independently
  references the same key and the 22-byte format template at 0x43351a.

| Key | Arm | Observed reader | Model |
| --- | --- | --- | --- |
| u | 0x40bce41 | 0x46a7a50 | signed quantity |
| p | 0x40bd10d | 0x401ad80 | PositionMap |
| D | 0x40bd16c | 0x3c86010 | daily volume map with one more wrapper |
| l | 0x40bcec4 | 0x3fd2100 | Time |
| S | 0x40bcf1d | 0x40c0970 | scaled and raw volume |
| r | 0x40bcdbe | 0x3ef2dc0 | unsigned scaled volume |

- The position and daily volume maps use different tree iterator
  destructors at 0x390eca0 and 0x390e190. The output ends with a
  qword store at +0x70. The model checks its 120-byte size.
- Both the map and sequence paths supply the packed date 0xf6401a
  (`bf 1a 40 f6 00` at 0x40bd7d7 and `be 1a 40 f6 00` at
  0x40bddae). This is the epoch default of the p05 DateTime model.
  The optional version fails the source control.

## Implementation and comparison

[prepare.py](prepare.py) checks four pinned MIT source hashes and assembles
only the needed type definitions and secondary readers in a temporary
directory. It borrows the scalar, L1Map, time, position and volume
definitions from p05 and the comparison scaffolding, global allocator model
and offline dependency paths from the [pair-set harness](../RE-002-node115-json-pair-set/).
[reader.rs](reader.rs) supplies the new record and the counterexamples.
The actual field type names and original inlining choices remain inferences.

| Source variation | Result against 7,492 bytes |
| --- | --- |
| Use Option for the time | 7,403 bytes |
| Remove the extra daily wrapper | 7,462 bytes |
| Put the extra wrapper around the positions instead | 7,492 bytes, 225 differing non-relocation bytes |

The shared comparator checks direct references against the symbol bindings
and all GOT destinations via dynamic relocations. The two calls to the
`_Unwind_Resume` PLT stub at 0x63f0a50 are explicit exceptions to its
FDE-start rule. [context.py](context.py) checks the caller, field switch,
default dates and the PC32 data marked `unchecked_data` by the generic
reader. The six Display references target 0x46dd7f0. This 19-byte shim
loads a string pointer and length and jumps to Formatter::pad at 0x167fa70.
The local out-of-line formatter uses a different register assignment.
All four de.rs locations agree at 1838:17 or 1849:17. The two read.rs
locations are 570:9 in the target and 597:9 in the probe. Source paths
differ. The match covers the function body with relocation qualification,
without a full link or an equivalence claim for its helpers.

## Reproduce

Run at the repository root with Python 3.14.5, cargo and rustc 1.95.0,
and the x86_64-unknown-linux-gnu target installed. Tested on macOS arm64.
The script stages the pair-set manifest with the vendored serde 1.0.229
derive feature and the supplied [lockfile](Cargo.lock). Cargo runs
`build --offline --locked --release` with a fresh home for each build.
Rustc uses edition 2021, opt-level 3, ThinLTO, four codegen units,
v0 symbols, checked overflow and saved objects. The linker is a no-op.
The root and temporary paths are remapped to /w and /probe.
No harness or target is executed.

```sh
p=research/work-items/RE-002-node115-perp-user-json-reader
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_perp_user_json_reader_115.py
```

The first capture used `--write`. [offline.log](offline.log) records the
two independent builds, three source controls, eight one-bit corruptions
and one shifted relocation. The record comparison ignores volatile LLVM
suffixes and registry labels. The unlinked function bytes must be identical.
No gate change is requested. The next question is whether the daily wrapper
also explains the corresponding MessagePack reader.

## Rebuilding on Linux x86-64

The original record was emitted on macOS. With the same Rust 1.95.0
target on Linux the function body and unwind record reproduced, but
the v0 names of serde_core and serde_json carried different crate IDs.
The original comparison rejected the new record. [Linux output](linux.json)
retains the second set of symbols alongside the original evidence.

The fallback requires the complete stable Linux record and compares
both sets of Rust symbols with GNU c++filt -s rust (binutils 2.47).
Only the two observed crate ID pairs are mapped. Rust back-references
are decoded before the comparison, since changing a crate ID's length
changes their spelling. The existing LLVM suffix and registry ID rules
still apply. No additional machine-code fields are excluded.
See the [offline rebuild and controls](linux.log).

Two anonymous symbol names also differ, at the six duplicate-field
references and two source Location references. The verifier pairs
those two exact spellings. This permits no change to the template
payload, reference offsets, operand kinds, addends or target records.
It gives no additional credit for the already disclosed source line
differences.
