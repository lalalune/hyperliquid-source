# RE-005 #3912 · Retracement JSON writers in tag 89

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout ea35af179f. Independent [Rust probe](probe.rs) in the
locked RE-010-alt-action-serializers harness. Static analysis only.

## Evidence

The two [residuals](../RE-001-node115-fde-residual-ledger/residual.tsv)
are writers of the retracement field. All addresses are ELF VAs. Follow
the [dispatcher calls](../RE-005-i3912-action-dispatch-calls/operands.tsv)
and decode each branch from its enclosing FDE. Both adapters load the
11-byte string at 0x91e95c. See [the branch log](offline.log).

* Compact path. The call at 0x4d8bce8 reaches 0x51a1f40, which calls
  0x5209fe0 at 0x51a204b. Two tail jumps at 0x5209ff4 and 0x509d69a
  pass through 0x509d5e0 to 0x51a0c40.
* Pretty path. The call at 0x4d843e8 reaches 0x51a1dc0. Its call at
  0x51a1ec7 reaches 0x5209ac0, whose call at 0x5209b1a reaches 0x51a0eb0.

The compact entry compares the dword at rdi with 1 at 0x51a0c48.
The equal branch selects px (length 2), the other selects pct (3).
The string pointer and length are loaded at offsets 16 and 24 at
0x51a0d11 and 0x51a0d15 after writing the colon. Both key and value
call the escape writer. Pretty checks the same tag at 0x51a0ebe.
Its px arm checks the indent against usize::MAX at 0x51a0ed1 before
incrementing it. Both arms can branch to 0x51a156b on overflow.
These tests concern serialization of a valid value. They establish
no behavior for decoding malformed input.

## Implementation and comparison

The two independent clean builds agreed on [unlinked](unlinked.bin)
and [placed](bodies.bin) slices and the [full comparison](comparison.json).
Each STT_FUNC and .text FDE covers the entire indicated half-open extent.

| Writer | Extent | Unlinked equal | Fixed equal | Placed equal | CFI rows |
| --- | --- | ---: | ---: | ---: | ---: |
| Compact | 0x51a0c40..0x51a0ea7 | 572 | 563/563 | 615/615 | 8 |
| Pretty | 0x51a0eb0..0x51a1578 | 1626 | 1604/1604 | 1736/1736 | 16 |

The two predictions match all 2,351 bytes after placement. Decoded CFI agrees, no LSDA on either
side. No credit for parents, helpers or twins. The probe takes function
addresses to preserve both pointer arguments. Display and reserve
callers keep the string helper and layout arguments shared. Removing
the skipped zero-sized Cell fields gives 609 and 1824 bytes. The Cell
models weaker aliasing assumptions and delays payload loads. Actual
Rust types, wrapper names and the original cause of that ordering
remain unknown. Both wrappers emit just the inner string.

[compare.py](compare.py) removes both FDEs from lookup, replaces both
bodies with zeros, then repeats with FF. Both runs predict the same
46 destinations. Four-byte PC32, PLT32 and GOTPCREL placeholders must
start at zero with addend -4. Apply S - P - 4 at each emitted field.
No final masks. Each individual +8 shift, flipped first opcode and
one-byte truncation is rejected.

* Resolve px at 0x91e41b and pct at 0x91e959 from RIP loads in the
  disjoint MessagePack writer 0x51a1970.
* Intersect direct calls from 0x509d5e0 with matching compiled helper
  bodies outside their own relocation fields. This selects
  format_escaped_str_contents at 0x50a3510 (552 bytes, six sites)
  and reserve at 0x5963a10 (142 bytes, thirty sites). The ELF symbol
  memcpy identifies a unique GLOB_DAT slot 0x64df508 (four sites).
* The end of 0x5180740 independently supplies a Location at 0x64a3b90
  and GOT slot 0x64df520. Resolve their RELATIVE addends to 0x449ad3
  and 0x1681da0. Compare the serde_json ser.rs suffix and line 2022,
  column 9 to the object's relocated Location. Absolute path and
  path length differ. Check the addition overflow message prefix.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42 and rustc/Cargo
1.95.0. [build.py](build.py) adds only probe.rs in a disposable
harness copy, with its existing Cargo.lock, serde_json 1.0.154,
--release --locked --offline --target x86_64-unknown-linux-gnu,
ThinLTO, overflow checks, opt-level 3, 16 codegen units and save-temps.
No executable is run.

```sh
P=research/work-items/RE-005-i3912-retracement-json
python3 "$P/compare.py" work/r8-one --build
python3 "$P/compare.py" work/r8-two --build
python3 "$P/compare.py" work/r8-plain --build --plain
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/compare.py" work/r8-one --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

The probe measures these two FDEs only. Nested helper relocations,
complete panic and allocator implementations, data placement,
vtables, encoded unwind and whole-ELF identity remain open. No gate
change. Next check the field adapters' own bindings against these
payload addresses, including the compact tail call.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). Both measured functions
qualify outside relocation fields and differ in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
