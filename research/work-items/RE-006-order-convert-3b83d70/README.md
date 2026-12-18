# RE-006 #3915 · OrderWire conversion and cleanup at 0x3b83d70

Orderbook. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 99ca2fd252 with the paired TWAP build and OrderWire links
packets. Can the existing TryFrom implementation reproduce the shared
converter when the owned strings pass through a fallible decimal reader?

## Evidence

ELF VA 0x3b83d70..0x3b83f11 exclusive. The five calls at 0x2893dff,
0x3be447f, 0x5179dbf, 0x2893ce3 and 0x3be4363 use GOT slot 0x64e4cf8,
RELATIVE to this one FDE. The new build preserves both wrapper hashes
from [the links packet](../RE-006-order-links-2893d90/README.md).
Each wrapper compares the first result word to 418.

The converter passes the input pointer unchanged to the first call
at +0x36. On tag 418 the call at +0x57 gets input+24. Both calls use
0x64e4d00, RELATIVE to 0x3be4ba0. The inferred price and size land at
result+24 and +32. The four-byte asset goes from input+64 to result+40.
The first failure branch at +0xb1 preserves the error payload and
tests the remaining string capacity. The nonzero path frees through
0x64df4a0 at +0x112. The second failure branch at +0x11a bypasses
that free. The unwind cleanup also uses the same slot, followed by
_Unwind_Resume through the PLT at 0x63f0a50.

## Implementation and comparison

The unmodified RE-008-fam-a-order-decoders/wires harness takes the
address of the owned String through black_box and parses a u64. This
gives a 447-byte converter with stack copies of the strings and three
relocations. In a fresh copy, build.sh changes only the called parser
expression and adds the repository's RE-010 scaled function verbatim
from src/node115-alt-trading-action-deserialize/src/decode.rs. It keeps
the original error layout probe and TryFrom source. This produces
a 417-byte converter using the input addresses and a cleanup landing
pad. The helper may unwind. The two build results establish one
sufficient source change, without isolating a single compiler pass.

One new physical FDE. All 17 selected object pairs match. raw.bin
has 397 of 417 bytes equal, all differences in four GOTPCREL fields
and one PLT32 field. Applying S+A-P with addend -4 and the observed
slots gives 417 of 417 equal in bodies.bin with no masks. The replay
checks CIE, FDE, LSDA, allocator and PLT references. It rejects the
447-byte baseline, truncation, extension, every single-byte change,
displaced fields and damaged exception records. offline.log retains
hashes, raw differences, caller and unwind records.

## Reproduce

Run from the repository root with Linux x86-64, rustc 1.95.0, Python
3.12, Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.
The first build may be reused from the TWAP packet. Both scripts use
the same locked dependencies, release ThinLTO, overflow checks and
allocator link inputs. Static only. No execution of built or captured code.

```sh
set -eu
p=research/work-items/RE-006-order-convert-3b83d70
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-006-twap-content-2037380/build.sh
bash "$p/build.sh"
python3 -B "$p/convert.py" work/wires-a work/i74/scaled-a work/i74/scaled-b >work/order-convert.log
cmp "$p/offline.log" work/order-convert.log
objdump -d -Mintel --start-address=0x3b83d70 --stop-address=0x3b83f11 artifacts/node/115/hl-node
```

Use --generate to refresh the object and comparison records. Use
--register and make catalogue for fp-orderbook. Placement depends on
the target. The compiled decimal helper is 413 bytes against 1,163.
Error kinds, precision, overflow behavior, formatting and full
component identity remain open. No gate claim. The target call at 0x3be4bca through
0x64e95c0 reaches 0x5c44210, already identified as rust_decimal
1.36.0 Decimal::from_str_exact by node115-vendor-5c44210. Its caller
compares EAX with 6. Next connect that result to the normalization
span in RE-004-node115-decimal96-normalize.
