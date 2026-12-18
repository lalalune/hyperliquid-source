# RE-001 #3929 · Shared queue ID callback at 0x3d53940

Foundation allocation, dependency rust-core. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6d14818757. Static only. No gate change.

## Evidence

Which function emits the u64 elements under both SettledOutcomeHistory
queue keys? Row 69107 in the s3 residual ledger has empty attribution.
One complete .text FDE at ELF VAs 0x3d53940..0x3d53b1d (file offset
0x3d52940, 477 bytes) takes four calls. Each entry writer walks the
two slices of a deque.

| Key | Field site | Entry FDE | Callback sites |
|---|---|---|---|
| sqp | 0x3c03ecc | 0x4658ca0..0x465905b | 0x4658dec, 0x4658e2f |
| sqpq | 0x3d2dc84 | 0x465a9e0..0x465ad9b | 0x465ab2c, 0x465ab6f |

The first field is loaded from +0xd8 and the second goes through
a field wrapper. See RE-007-node115-risk-question-entry for both
registered parents. The verifier rechecks their bytes and the
key loads at 0x3c03ebd and 0x3d2dc78 without registering them.
The callback writes newline or comma-newline and indentation, loads
one qword at 0x3d53a42, calls 0x3d169d0 at 0x3d53a4a, checks capacity
and copies a nonempty digit string via memcpy at 0x3d53a73.
It sets the byte at +32 on the serializer before returning zero.

## Comparison

Rust v0 symbols identify the core FnMut forwarding implementation
used by try_for_each inside serde_core collect_seq. Qid is a derived
u64 newtype stand-in. The source name and which original types share
the code are unknown. The compact u64 and collect_str instantiations
affect inlining. Without the compact instantiation an exploratory build
gave 382 bytes. The nearby 0x3d534c0 and 0x3d53640 bodies also have
382 bytes, with calls to distinct outlined writers. Neither is credited.

One relocation-qualified window, zero raw-equal and zero unmatched in
the single-body scope. 441/477 bytes equal raw, 437/437 outside the ten
four-byte ELF RELA operands with addend -4. bodies.bin is the unplaced
object code. census.json retains raw target bytes, both caller checks,
CIE/CFA equality without LSDA and the binding of each field. Five PLT32
calls reach four reserve sites and itoa's u64 writer. Three GOTPCREL
fields resolve to memcpy twice and panic. Two PC32 data operands match
the 40-byte unreachable message and serde_json/src/ser.rs:510:42
with differing source path prefixes. All stable byte flips fail.
Every flipped displacement fails destination validation. Shortening
the unwind range fails. The reserve, itoa and caller key writer compare
outside relocations. Their nested bindings, other callers, placement,
vtables and ELF identity remain open.

## Reproduce

Run in the checkout root with Python 3.12.3, Capstone 5.0.7, GNU c++filt
2.42 and rustc 1.95.0 (LLVM 22.1.2). Use a fresh output directory.
The comparator stages Cargo.toml.in in work, uses locked offline
serde 1.0.229, serde_json 1.0.154, itoa 1.0.11 and the existing jem_abi
probe, with two jobs, ThinLTO, opt-level 3, overflow checks, 16 codegen
units, saved temporary objects and v0 symbols. It compares two clean
builds and runs the wrapped zero and u64 maximum test. No node execution.

```sh
p=research/work-items/RE-001-node115-pretty-deque-ids
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py" work/pretty-deque-ids --build
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation used census.py --write and register.py --register,
then make catalogue. Next isolate the separate u64 formatter call
in the 382-byte siblings and verify its addresses independently.
