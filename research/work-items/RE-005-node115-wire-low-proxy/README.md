# RE-005 #3912 · HIP-3 proxy cleanup and the cancelAll asset list

Component `action-wire`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9b32164c71`. Addresses are ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: Four 141-byte Hip3StarOperation destructors each tail-jump
at +52 to a previously unregistered 190-byte function. In each destination
the variant at index 4 tests for the high-bit-only word at +8 before the
zero-capacity check and a four-byte element release. The
[existing enum](../../../src/node115-alt-trading-action-deserialize/src/deploy.rs)
has a required asset list. It generates a 185-byte destructor without the
sentinel comparison. Making only that list optional in [driver.rs](driver.rs)
recovers the five missing bytes in a controlled pair of builds.

Test results: [records.json](records.json) measures four normalized-only
matches, zero raw-equal and zero unequal bodies. Each is 178/190 raw equal
and 178/178 outside three four-byte fields. The FDE program, range and
augmentation after the initial PC match for each pair. None has an LSDA.

Runtime logs: [offline.log](offline.log) records two clean locked builds,
the required-list control, two Rust tests and five Python tests. The
checkout prefix is removed from warnings. No captured executable ran.

| Enclosing drop | Proxy drop range, end exclusive | Jump table |
| --- | --- | --- |
| 0x21da430 | 0x21da710..0x21da7ce | 0x5e4db4 |
| 0x2c9e7f0 | 0x2c9f730..0x2c9f7ee | 0x60b944 |
| 0x36de320 | 0x36ded40..0x36dedfe | 0x79c148 |
| 0x3b63c10 | 0x3b63e90..0x3b63f4e | 0x7ae400 |

## Static observations and inference

[rebuilt.bin](rebuilt.bin) is the original linked function from the Rust ELF,
stored once. All four uses have separate target comparisons.
[verify.py](verify.py) checks these three operands in both images.

* The PC32 load at +44 selects a signed relative table. All six entries
  resolve to +57, +57, +57, +65, +153 and +84. The linked table's six
  PC32 relocations also resolve to those instructions. The first three
  cases return. The fourth frees 16-byte Cancel records. The fifth
  frees four-byte assets when present. The sixth handles 56-byte Order
  records and a second optional vector at +24 with 32-byte elements,
  consistent with the builder's SubBuilder list. The unsigned branch
  above index 5 frees byte storage, consistent with SendAsset's string.
* The GOTPCREL call at +107 and tail jump at +186 share the linked
  `_rjem_sdallocx` function symbol and addend -4. The enclosing destructor
  uses the same slot. In #115 both operands resolve to 0x64df4a0, whose
  R_X86_64_RELATIVE addend is 0x635de30, the
  [known sdallocx binding](../RE-009-i3910-storage-ownership-selector-drop/README.md).
  The allocator implementation receives no credit.

Controls change each linked operand, kind and addend, every target operand
and each unmasked byte. Offline tests also swap Cancel and CancelAll table
destinations, redirect the GOT entry, substitute another parent and truncate
the extent.

The optional representation is inferred from cleanup. The probe exercises
missing, null, empty and populated lists and a u32 overflow. Which wire
forms #115 accepts still needs evidence from the CancelAll field reader.
This supports the Option already used by the [action-wire codec](../../../src/action-wire/src/user/nested/perp.rs). Its explicit assets field and the alternative decoder stay unchanged. No separate credit for the enclosing
drops, CIEs or data. No component gate changes.

## Offline reproduction

Run from the root with Python 3.12 and Rust 1.95.0 on Linux x86-64.
The [script](build.sh) reuses the vendored RE-010 decoder harness,
separate empty Cargo homes and target directories, edition 2021, ThinLTO,
16 codegen units, optimization 3, checked overflow and --emit-relocs.
The whole ELF digest can depend on linker and checkout path.

```sh
d=research/work-items/RE-005-node115-wire-low-proxy
CARGO_BUILD_JOBS=6 bash "$d/build.sh" work/proxy
python3 -B "$d/verify.py" --build work/proxy
python3 -B -m unittest -v tests/test_action_wire_low_proxy_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Omit --build to replay the archived measurements. Use --write with
--build to regenerate the excerpt and comparison after both builds agree.
