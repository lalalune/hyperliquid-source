# RE-001 #3929 · Pretty JSON unit tag t

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e66f5aacf6. One s3 empty-attribution FDE, action-wire allocation,
vendored-crates dependency. Static analysis only. No gate change.

## Evidence

All addresses are ELF VAs. The dispatcher at 0x46b9320..0x46bae39
subtracts 0x14 and selects the table at 0x7d701c. Entry 18 is the
unique entry of the first 78 going to 0x46ba391. That block loads the
buffer pointer, takes the one-byte literal t at 0x7d9f88 and calls
0x4593000 at 0x46ba3a0. The FDE ends at 0x4593091. It writes 0x22 to
the vector, calls 0x46708b0 at 0x4593023, then writes another 0x22.
Either capacity boundary calls 0x43bd910 to reserve one byte.

This is consistent with a unit variant in the pretty JSON vote
dispatcher (see RE-001-node115-pretty-ll-yy). The escaping loop uses
serde_json's ESCAPE and HEX_DIGITS tables. The exact enclosing generic
symbol and the business meaning of t remain unknown.

## Implementation and comparison

The probe in add.rs uses serde_json 1.0.154 format_escaped_str on
Vec<u8> with PrettyFormatter. It ignores the infallible buffer result.
In a temporary vendored copy it forces the outer formatter inline and
outlines format_escaped_str_contents. These attributes model the
observed call boundary. A direct pretty serializer probe with the outer
function outlined gave 710 bytes, or 150 with both functions outlined.
The non-generic buffer wrapper gave 149 with an indirect call. The
generic formatter wrapper gave the matching direct call.

Two clean builds give the same complete 145-byte FUNC and frame,
134 bytes raw-equal and 133/133 equal outside PLT32 fields at offsets
36, 99 and 135. bodies.bin is the compiler section. census.json keeps
hashes, raw differences, actual relocations, destinations and CFA bytes.
All masks are four bytes, addend -4. The two distinct object symbols
referenced by the three calls resolve within this build. Their complete
bodies also agree outside relocations.

| Existing target | Length | Raw equal | Outside relocations | Unwind |
|---|---:|---:|---:|---|
| 0x46708b0 escaped contents | 552 | 512 | 512 | equal |
| 0x43bd910 reserve | 142 | 130 | 130 | CFA padding differs |

No helper credit. The script checks all 16 operands across these three
bodies, including the four reserve calls inside escaped contents.
GOT 0x64e13d8 and 0x64e13e0 resolve to 0x946dcc and 0x946ecc. All 256
escape bytes and 16 lowercase digits are checked. The memcpy import,
handle_error destination and finish_grow FDE entry are checked. These
checks leave allocator internals, linked layout and the remaining
dispatcher cases open. Next compare the 0x46cf1e0 vote payload.

One-bit operand mutations still pass masking but fail destination
checks. Entry-byte changes and shortened frame ranges fail. The Rust
test exercises empty, escaped, multibyte and one-byte strings at four
initial capacities. Only the independent fixture runs.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools
and rustc/Cargo 1.95.0. Cargo.lock, offline vendored dependencies,
opt-level 3, overflow checks, ThinLTO, 16 codegen units, path remapping
and saved temporaries are set by Cargo.toml.in and census.py.

```sh
p=research/work-items/RE-001-node115-pretty-unit-t
python3 "$p/census.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation uses census.py --write, register.py --register and
make catalogue.
