# RE-005 #3912 · Global and validator vote comparisons

Action-wire, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Neither probe nor capture executed.

## Evidence

Three complete .text FDEs already have relocation-qualified windows from
[alternate vote ordering](../RE-001-node115-alt-vote-ordering/). Can we
place all three with their text jointly withheld? The object body hashes
are unchanged. The new comparison puts 81 PC-relative fields back into
the compiler output. All 6,644 bytes agree after placement, zero remaining
masks, zero normalized-only or unmatched in this set. No new extent credit.

| Inferred method | Start | End exclusive | Inbound instruction | Object bytes equal | Fields | Switch VA / entries |
| --- | --- | --- | --- | ---: | ---: | --- |
| VoteGlobalAction::cmp | 0x4d3bbe0 | 0x4d3c990 | 0x4dcc283 | 3376 | 40 | 0x91310c / 113 |
| VoteGlobalAction::eq | 0x4e08ed0 | 0x4e09953 | 0x4d575c7 | 2560 | 37 | 0x9158f8 / 113 |
| ValidatorL1VoteAction::eq | 0x4e0b6a0 | 0x4e0b861 | 0x4d59be4 | 433 | 4 | 0x915b08 / 7 |

[compare.py](compare.py) checks both clean builds including direct helper
records, full Rust STT_FUNC extents, CIE bytes and CFI instructions. Frame
locations and pointers are excluded. No LSDA. [comparison.json](comparison.json)
stores object bytes, operands, switch vectors, helper records and placements.
[placed.bin](placed.bin) concatenates the resulting functions in table order.
Each four-byte field starts zero with addend -4 and receives destination
minus the PC after the field. All three target ranges are filled with 00
and again ff before computing the placements. The intact ELF is used for
the final comparison. [offline.log](offline.log) includes alternate
destination, field mutation, first and last byte and +/-1 extent controls.

## Placement evidence and inferences

The two 113-arm tables and the seven-arm table are each unique in .rodata
under the full compiler switch vector. The imports resolve to memcmp
(0x64dfb50, 12 sites) and bcmp (0x64df9f8, 11 sites). Both equality
dispatchers reach 0x4e0a200. The global dispatcher also reaches the validator
at +0x7d1. Its destination is supplied by the joint build.

* Ordering uses the map calls of the matching peer at 0x542ad20 and two
  slice references at 0x57d5c97 and 0x57d5cbf. At +0x4f7 the
  probe's tree is 199 bytes versus 265. Search the lane for the nearest
  instance matching the tree called by peer 0x1d68ec0 outside three
  call displacements, requiring one repeated iterator destination.
  This selects 0x4d3dcd0. Its Rust body is still open.
* Equality uses 13 pairs of references in 0x4e41510 and 0x5378220.
  WITNESS records the hypothesized correspondence. Both sites must
  resolve to the same FDE and the 12 L1Map bodies must match the right
  compiled helper outside its own relocations. The remaining tree at
  +0x44a resolves to 0x5240ea0 but has 1,001 bytes versus 933 compiled.
  The slice at +0x652 and +0x67a uses the highest of three matching
  instances. Other direct children use the nearest matching lane FDE.
* The vote probe at 57a0c0064164676723a35b5166805a771190a822 with
  [outcome changes](../RE-005-outcome-eq-4e0a200/outline.patch) inlined
  iterator equality. For example the helper reached through +0xb9 measured
  863 bytes versus 425 at 0x4e06990. [iterate.patch](iterate.patch) keeps
  that operation out of line. It reproduces the twelve map wrappers,
  leaving their iterator implementations open. Identical wrappers can
  call different iterators. The witness pairings and placement order
  are empirical layout assumptions learned from this binary. They do
  not independently identify types or predict an unseen link.

No helper or peer is newly counted. Recursive calls, ABI and type
uniqueness, absolute unwind layout, other data and vtables, component
denominator and whole-ELF identity remain open. No gate change.
Next compare the less-than dispatchers at 0x4ecbb50 and 0x4fb0590.

## Reproduce

Linux x86-64, cargo and rustc 1.95.0, Python 3.12 and GNU binutils 2.42.
At repository root with the source commit available and fresh paths:

```sh
d=research/work-items/RE-005-global-vote-4d3bbe0
bash "$d/build.sh" work/m6b
bash "$d/build.sh" work/m6c
python3 -B "$d/compare.py" --builds work/m6b work/m6c
python3 -B "$d/compare.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4d574e0 --stop-address=0x4dcc290 artifacts/node/115/hl-node | grep -E '4d575c7:|4d59be4:|4dcc283:'
```

Append `--write --register` to the two-build command to regenerate with
byte_windows_io.replace_windows, then run `make catalogue`. Registration
requires the original object and target hashes in the action-wire shard.
