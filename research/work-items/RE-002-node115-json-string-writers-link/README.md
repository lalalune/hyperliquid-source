# RE-002 · JSON string writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover four complete 150-byte format_escaped_str functions from the
[Wave 4 census](../RE-002-node115-thinlto-wave4-census/) and six
552-byte format_escaped_str_contents helpers from the
[Wave 17 census](../RE-002-node115-concrete-crates-wave17-census/).
Use the locked [Wave 20 JSON B build](../RE-005-node115-wave20-serde-json-b-census/)
with Rust 1.95.0 and serde_json 1.0.154. Check the earlier compiler bytes,
function boundaries and relocation geometry at every [start](windows.json).
Both compiled symbols per case have identical code and relocation fields.

## Evidence

* The complete compiler ESCAPE and HEX_DIGITS objects form a unique
  [272-byte sequence](source-tables.bin) at `0x946dcc`. Unique relocated
  GOT pointers at `0x64e13d8` and `0x64e13e0` identify its two parts.
  Compare all 256 escape entries and the 16 digits. Each single-bit
  perturbation at the 272 source offsets differs. The tables contribute
  no code credit. Resolve memcpy separately via GLOB_DAT.
* Validate the [34 reserve helpers](../RE-002-node115-sort-reverse-link/).
  Exclude all ten measured intervals from the external call search.
  Decode the nearest flanking candidates from their own FDE starts.
  Each pair agrees on its reserve destination within 1 MiB. Retain 20
  observations from 13 external functions without crediting them.
* Each wrapper has one contents helper within the following KiB. Verify
  agreement on the allocator destination and check the compiler cross-call.
  Six distinct reserve destinations serve the six helper copies.
  These placement rules are tested specifically on this image.

## Checks and replay

The [comparison](linked-comparison.json) improves from 3,655 equal bytes
to **3,912 of 3,912** after resolving 36 PLT32 and 36 GOTPCREL fields.
No masks apply. The 10 CIEs and unwind programs agree separately. No
entry has an LSDA. Every shifted start and each one-bit compiler mutation
fails or invalidates a relocation. Individually shifting each destination
by eight bytes gives 73 differences in 72 tests. All 1,476 alternate
bindings fail with 5,470 differences.

From the repository root with Rust 1.95.0, cached dependencies,
Python 3.14 and Capstone 5.0.7 run

```sh
set -e
p=research/work-items/RE-002-node115-json-string-writers-link
out=$(mktemp -d)
for n in 1 2; do
    CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out/$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both builds. Neither node nor
probe was run. Other string writers, vendor revision, remaining data
and whole-ELF identity remain open.
