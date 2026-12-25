# RE-004 #3908 — perpetual and spot tick divisors

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline f0b1f97c84. MIT Rust adapted from
[perp-divisor-native](../RE-004-i3908-spot-meta-and-px-diff/perp-divisor-native/)
and [spot-divisor-native](../RE-004-i3908-spot-meta-and-px-diff/spot-divisor-native/),
with the decimal loop from [five-digit-floor](../RE-004-node115-five-digit-floor/).
Can the two complete price-divisor FDEs be rebuilt at their actual extents?

## Evidence

All addresses below are original ELF VAs. Two distinct rustc STT_FUNC bodies
match two complete .eh_frame extents after 11 recorded four-byte relocations.
No other differences. No credit here for copies in other codegen units.

| Caller and call | Target range | FDE | Prior Rust | Raw equal | Relocations |
| --- | --- | --- | ---: | ---: | ---: |
| 0x2891e00 at 0x2891ee3 | [0x2891f50,0x289214b) | 0xd64a4c | 497 B | 491/507 | 4 |
| 0x2891cb0 at 0x2891d93 | [0x2892150,0x28923f0) | 0xd64a68 | 659 B | 644/672 | 7 |

`bodies.bin` concatenates only the two compiler sections. `census.json`
contains hashes, rel32 call bytes, all raw difference offsets, symbol and
operand records, .rela.dyn bindings, and both FDE encodings. CIE bytes and
CFA programs agree after excluding record lengths, references and trailing
NOP padding. The object spot entry has four extra padding bytes. No LSDA.
The guarded layout uses rdi for metadata, rsi for the index and rdx for
price. The result is in rax. Field and type names are inferred.

- Perpetual divides the asset number by 10,000 and checks the quotient
  against +80 and remainder against +16. The precision byte at row +29
  (stride 32) must be below 7. The exponent is 6 minus this byte.
- Spot first calls the fixed-tick lookup via 0x64e6a78 to 0x3d1a200.
  Nonzero bypasses the remaining work. Otherwise the pair at stride 32
  supplies token indices at +8 and +0. The exponent is quote +73 minus
  base +72 at stride 344. A borrow traps. For both paths a representable
  power of ten caps the five-digit scale. Power overflow keeps the scale.
- GOT slots 0x64df830, 0x64df848 and 0x64df620 resolve to 0x1680c10,
  0x1681e40 and 0x1680cbf for unwrap, subtraction overflow and bounds
  failures respectively. The PC32 fields select Location records at
  perp_meta.rs 163:38 and 287:28 and spot_meta.rs 119:33, 590:25 and
  1055:9. The checker binds these source paths, coordinates and slots
  separately from the relocation masks.

## Implementation and comparison

Compiling both functions together with a common inline scale calculation
reproduces the upper decimal branches. The loop handles the first two
decades separately and tests the last u64 boundary explicitly. In this
build a plain checked subtraction in perpetual produced 504 B because it
reused subtraction flags. Splitting the valid domain from the checked
failure path recovers the separate compare against 7. In spot the ordering
of the pair borrow, token slice and pair copy affects load scheduling.
Using map_or for the spot cap previously gave different overflow edges.
These are reproducible code generation choices. Original source syntax
and the full metadata layouts remain unknown.

## Reproduce

From repository root with rustc 1.95.0, Python 3, pyelftools 0.33 and
Capstone 5.0.7 on Linux x86-64. Static only. No external crate graph.

```sh
mkdir -p work
q=research/work-items/RE-004-node115-tick-divisors
python3 -B "$q/census.py" >work/check-ticks.log
cmp work/check-ticks.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -O --edition 2021 --crate-type lib -C overflow-checks=yes --emit obj --remap-path-prefix "$q/l1=l1" "$q/ticks.rs" -o work/ticks.o
readelf -Wr work/ticks.o
objdump -d -Mintel --start-address=0x2891cb0 --stop-address=0x28923f0 artifacts/node/115/hl-node
```

Two builds produce identical objects. The static guard checks cover all
256 precision bytes (249 rejected) and 65,536 decimal pairs (32,640
borrows). These are branch-domain counts, without runtime execution.
Entry corruption and truncation fail. A one-bit redirected GOT operand
passes masking alone and fails independent destination validation in
both bodies. Regenerate using `python3 -B "$q/census.py" --generate`,
then `python3 -B "$q/register.py"` and `make catalogue`.

The external Rust tick declaration models a call boundary. The helper,
actual panic routines and source strings, final GOT placement and linked
unwind records remain separate identity obligations. No vtable references
observed here. Identity remains open. Next check the linked callers with
these divisors and the full metadata required by the fixed-tick probe.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads five first-party panic Locations in these windows: `l1/src/perp_meta.rs:163:38` and `287:28` in 0x2891f50,
`l1/src/spot_meta.rs:119:33`, `590:25` and `1055:9` in 0x2892150. The harness had that code inline in `ticks.rs`.
It now lives in two `[path]` modules, `l1/src/perp_meta.rs` (`Perp::row`, `digits`) and `l1/src/spot_meta.rs`
(`token`, `Spot::pair`, `Spot::digits`), placed on those lines and columns by padding; names are provisional.
`census.py` passes `--remap-path-prefix PACKET/l1=l1` so rustc writes the file names as node 115 does
(checked by listing the Location records of the built object). A first version that read the token table length
after copying the pair entry differed in 12 bytes of 0x2892150 (the target loads `tokens.len` first);
`Spot::digits` therefore takes the entry by reference and builds the token slice before the copy.
bodies.bin is unchanged; census.json changed in the recorded flags, object and source digests.
`tools/panic_locations_115.py` now reports 0 first-party Locations without harness code.
