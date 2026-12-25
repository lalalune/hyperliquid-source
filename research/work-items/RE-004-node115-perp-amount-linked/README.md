# RE-004 #3908 · Perpetual size conversion and reduction at 0x22e5380

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 46381636e50ceee19f5fe5f5b00cd6793df2e06d. Static only.
Which quantities survive the conversion and the optional position test
before the bounds helper? One complete caller-side Rust comparison.

## Evidence

ELF VA [0x22e5380,0x22e5694), file offset 0x22e4380, FDE 0xcfa32c.
Scanning .text for E8 rel32 to the entry and decoding from the enclosing
FDE finds 0x2d35ca4 in [0x2d35a80,0x2d3685c). The
[dispatch packet](../RE-007-oracle-update-dispatch-115/) left this
conversion external. The caller passes output, request, user, reference
and state in rdi, rsi, rdx, rcx and r8. It tests the output word for
0x1a2 at 0x2d35cb1.

* The request index at +56 splits at 10,000. The quotient must equal
  state +80 and the remainder must be below the length at +16. Otherwise
  the [unwrap edge](../RE-001-node115-loc-edge-22e5687/) references
  l1/src/perp_meta.rs 163:38. From state +8 the row stride is 32.
* At 0x22e53dc row +29 supplies d. Values above eight reject with
  0x6a. The factors 10, 100, 10000 and 100000000 give 10^(8-d).
  The unsigned request size at +64 must divide exactly. Both the
  narrow and wide divisions test the remainder. The accepted quotient
  is in rax at 0x22e547e.
* Only a set byte at +81 calls through 0x64e4e80 at 0x22e54b3.
  The slot resolves to the [signed position reader](../RE-007-node115-position-queries/)
  at 0x44895f0. At 0x22e54e8 negation followed by cmovs preserves
  magnitude 2^63 for the most negative value. The unsigned ja at
  0x22e54f2 rejects strictly larger sizes. Zero position also rejects.
  The input side at +80 must be clear for a positive position and set
  for a negative one. Failure writes 0xd3. Zero size with a compatible
  nonzero position passes this step.
* At 0x22e550d the side inverts. Request word 0x8000000000000001
  skips 0x292a7c0 with flag two and value zero. Otherwise 0x22e5567
  calls it with the inverted side. The error copy starts at 0x22e5609.
  On success output +8/+16 holds the optional bound, +24 the index,
  +32 the quotient, +40 the unsigned word at request +72 converted to
  f64 and multiplied by 60, +48 the helper value and +56..58 the
  reduction flag, request +82 and inverted side. All u64 inputs yield
  finite products. The infinity check remains in the code.

## Comparison and limits

[perp.rs](perp.rs) adapts MIT layouts from the
[perpetual view](../RE-004-node115-perp-twap-trigger/) and
[spot conversion](../RE-004-node115-spot-amount-linked/).
Reduction, bounds and minutes are inferred roles. Only the leading
state layout, error extent and selected tags are modeled. The two
external Rust contracts receive synthetic data in tests. The margin
adapter jumps to an external symbol. The position reader is already
credited to risk. Neither helper receives credit here.

Testing magnitude first emitted 786 bytes. Testing zero, sign against
the original side, then magnitude, with the inverted side captured up
front, gives 788. Two independent builds agree on the full STT_FUNC
[bodies.bin](bodies.bin) and [census.json](census.json). 757 bytes
match raw. All 31 differences are inside eight four-byte ELF RELA
operands with addend -4. Placing only these fields gives exact agreement
on 197 instructions. The checker binds four floating constants, both
GOT targets, the direct call and diagnostic separately. The diagnostic
in the probe retains its own file and line. The CIE agrees and the FDE
range and CFI agree excluding header pointers and trailing zero padding.
No LSDA or vtable in this body.

All 788 single-bit mutations and eight shifted destinations fail.
The exclusive-limit build retains the same length and differs at +0x163,
+0x173 and +0x188 outside relocations. Five tests cover both signs,
precision 0..8 and invalid values, metadata bounds, exact division,
tag propagation and duration. Remaining gaps include helper integration,
actual error types, diagnostic data identity, runtime behavior and full
component identity. No gate change. Next compare the two bounds paths
inside 0x292a7c0.

## Reproduce

Linux x86-64, rustc 1.95.0, std only, ThinLTO, optimization 3, overflow
checks, eight codegen units. [offline.log](offline.log) records tool
versions and raw results. Only the synthetic tests execute.

```sh
p=research/work-items/RE-004-node115-perp-amount-linked
bash "$p/replay.sh" >work/perp.log
cmp "$p/offline.log" work/perp.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22e5380 --stop-address=0x22e5694 "$elf"
objdump -d -Mintel --start-address=0x2d35a80 --stop-address=0x2d35cbc "$elf"
objdump -d -Mintel --start-address=0x44895f0 --stop-address=0x44896ed "$elf"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/perp_meta.rs:163:38` in 0x22e5380; the harness had that code in `perp.rs`.
It is now `Meta::info` in `l1/src/perp_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
census.json records the Location: it was (amount/perp.rs, 80, 35) and is now (l1/src/perp_meta.rs, 163, 38), the values node 115 holds; the object files of this replay contain that record. The module carries rustfmt::skip (its padding is deliberate); rustfmt --check on perp.rs still passes. The replay copies l1/ next to its copy of perp.rs and maps it with a second --remap-path-prefix. bodies.bin is byte-identical; census.json was regenerated with replay.sh --generate and differs only in that Location.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
