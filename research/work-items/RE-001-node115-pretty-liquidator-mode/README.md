# RE-001 #3929 — Optional liquidator mode in the HH vote

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference bf7b68e049. Foundation research allocation, dependency
vendored-crates. One empty-attribution residual-ledger-s3 window.
Static analysis only. No gate request.

## Evidence

The entire .text FDE at ELF VA 47323c0..47324e3 writes the m field.
In caller 46b9320..46bae39 the LEA at 46b978b selects HH at 7da318,
ECX carries two, R8D carries four and 46b97a0 calls 4593400. The LEA at
46b97b1 selects RBX+72 and the call at 46b97d8 enters this writer.
It passes m from 7da15e to 4713ba0. The two unreachable branches
reference 7db8e6 and panic Locations 6494348 and 6493ad0, matching
serde_json/src/ser.rs 747:42 and 664:42. These are RawValue branches
of SerializeStructVariant::serialize_field and SerializeMap::serialize_value.

At relative hex 5b, a tag of three selects null. The other path calls
44a2430 at +93 and checks the result. That FDE ends at 44a255d.
Tag zero selects e at 7d0bd9, one selects x at 7d0ea0, the remaining
valid tag selects d at 7d0ea1. This fits the optional
Hip3BackstopLiquidatorMode in HH in
src/node115-alt-trading-action-serialize/src/vote_global.rs, and
independently confirms the mode context in RE-010-i3925-vaults-liquidator.
Nominal source types and behavior for invalid Rust discriminants are
unresolved. All ranges are end exclusive.

## Comparison

The independent Rust wrapper specializes SerializeStructVariant on
the vendored pretty JSON writer. The mode implementation uses
serialize_unit_variant. Other field users preserve code generation
context. With one unit the field measured 276 bytes and lost its
error test. In two units without the additional String and u64 entry
users it measured 285, with two memory adds replacing register adds
and stores. The measured profile uses release ThinLTO with checked
overflow and two units on the probe, LLVM import limit 100. The harness
uses the existing jem_abi probe. It adjusts only inline hints in temporary
copies of serde_core 1.0.229 and serde_json 1.0.154 as recorded in
specialize(). The flags and hints are experimental.

Two clean builds agree. The field has 247/291 raw bytes and 247/247
outside eleven four-byte PC32, PLT32 and GOTPCREL operands with addend
-4. The mode has 270/301 raw and 269/269 outside eight such operands.
Both have matching CIE and CFA programs without LSDA. Only the field
is newly registered, relocation-qualified. bodies.bin holds its
unlinked bytes. census.json includes the mode bytes, target hex,
raw differences, resolved calls, literal checks and caller context.
Each stable byte mutation fails, each masked operand mutation changes
its checked destination, shortening a frame fails and substituting d
for x fails. The Rust test checks None and all three valid variants.

The escape helper agrees outside its relocations, with deeper references
open. Key and reserve helpers still differ (522 vs 520, 127 vs 142).
No credit here for the mode, other helpers, callers, final placement,
whole-ELF data, vtables or unwind layout. Next isolate the adjacent h
field at 46b97f6 and its optional duration string.

## Reproduce

Repository root, x86_64-unknown-linux-gnu, rustc 1.95.0 59807616e,
LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and GNU c++filt 2.42.
Use a fresh directory. Only the independent Rust test is executed.

    D=research/work-items/RE-001-node115-pretty-liquidator-mode
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/pretty-mode-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to the census command, then --register
to register.py before make catalogue.
