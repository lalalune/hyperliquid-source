# RE-001 #3906 · Foundation diagnostics in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference tree is `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
All addresses are ELF virtual addresses. The node is read as data only.

Which diagnostic inputs can rustc reproduce at the addresses used by the
[Foundation list](../RE-001-node115-foundation-binary-inventory/README.md)?
The [probe](probe.rs) and [replay](replay.py) compare 218 objects. Two
independent compiler invocations produced identical objects. All 4,274
payload bytes match without masks, fixups or normalization.
[Existing windows](existing.tsv) intersect 93 probe objects at the
reference revision. Only the 125 disjoint objects (2,824 bytes) enter
the [registry shard](../../data-windows/foundation-diagnostics.json).
All 218 comparisons remain available independently of registration.

| Rust input | Addresses | Bytes | RIP-relative LEAs |
| --- | ---: | ---: | ---: |
| Format templates | 98 | 2,483 | 280 |
| Lock messages | 11 | 239 | 401 |
| Derived Debug names | 76 | 846 | 101 |
| Source filenames | 33 | 706 | 276 |

## Evidence

The scan starts at 5,247 inventory entries with decision `foundation`.
It checks each end against the decoded .eh_frame record, then uses
Capstone x86-64 detail mode to find direct RIP-relative LEAs. Each
[record](records.json) includes the enclosing start, instruction address
and bytes. The 1,058 instructions come from 241 distinct entries.
The scan omits references through indirection or other opcodes. The
[previous Location study](../RE-001-node115-foundation-base-src-locations/README.md)
also supplies 247 slots. The replay checks their R_X86_64_RELATIVE
addends, filename lengths, lines and columns against the ELF.

* At `0x15d3672`, `48 8d 3d a9 35 e7 fe` selects `0x446c22`.
  The same template for reporting lock order violations has 134 users.
  The encoded string ends immediately after its newline and NUL, 64 bytes
  in all. The [LockId implementation](../../../src/node115-base/src/lock_id.rs)
  supplies the corresponding operation.
* At `0x29b113f` and `0x4f0e79b`, the instructions select distinct
  29-byte copies of the unexpected Rayon index message, `0x60204f` and
  `0x9198b3`. Their following messages start at +29 and +53. One Rust
  definition accounts for the content of both copies.
* The instruction at `0x156f4b7` selects the file name at `0x444a53`.
  Stored filenames include the terminal NUL. Location lengths exclude it.

## Reproduce

Run from the repository root on Linux x86-64. The recorded environment
used Python 3.14.10, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0.
The probe uses only the Rust standard library. The replay creates
temporary modules at the observed source paths so that Location::caller
emits the filenames. It runs rustc +1.95.0 with --edition=2024,
--target=x86_64-unknown-linux-gnu, --crate-type=lib, -O, --emit=obj
and -Ccodegen-units=1. No linking or probe execution is required.

```sh
p=research/work-items/RE-001-i3906-foundation-diagnostics
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" --twice
python3 -B tools/run_tests.py --only tests/test_foundation_diagnostics_115.py
```

[Compiler payloads](probe.bin) are concatenated in ascending target
address order. The replay follows PC32 references to template symbols
and lock slices. For merged templates it requires the complete symbol
through the NUL. For derived labels it takes a complete unmerged
section or a single fixed-size SHF_MERGE element. Every payload failed
comparison one byte to either side and after independent bit flips
at its start, middle and end. See the [offline run](offline.log).

## Limits

The template spelling comes from the diagnostic data, decoded with
the [orderbook template method](../RE-006-i3915-orderbook-fmt-templates/README.md).
The Rust names follow the reconstructed lock and logging types.
The compiler verifies the encoding and extents. Placeholder u64 arguments
cannot resolve Display versus Debug choices or payload layouts. The
Foundation allocation follows observed consumers and the base source
paths. Other components can share these strings. This does not establish
unique ownership, identity of the caller, or how the linker placed the
copies. No function count or gate changes. The next comparison is the
corresponding argument dispatch and formatter slots in each caller.
