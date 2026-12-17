# RE-002 · JSON map key and sequence element writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover four 520-byte serialize_key and four 521-byte serialize_element
functions in the locked [Wave 5](../RE-002-node115-thinlto-wave5-census/)
w5_serde_http project with serde_json 1.0.154. Retain each ID and verify
the full original compiler slice and relocation geometry.

## Evidence

[windows.json](windows.json) gives the eight intervals excluded from
placement. Retain ten separate external functions in the
[comparison](linked-comparison.json).

* Find the compiler's adjacent 256-entry ESCAPE and 16-entry HEX_DIGITS
  tables uniquely. Confirm both GOT addresses and the dynamic memcpy
  slot. Recheck the [34 reserve copies](../RE-002-node115-sort-reverse-link/)
  against their complete FDEs.
* Independently rebuild six external format_escaped_str_contents
  functions from the same Wave 5 compiler unit. Their identical
  unlinked bytes lead to six distinct reserve destinations. This
  identifies one writer per reserve. Both compiler symbol aliases
  for that shared section remain in the log.
* Decode four nearby external writers from their FDE starts. At least
  four calls in each agree on one reserve. Their unreachable branches
  supply the 40-byte message, panic slot and source Location. One
  references line 641 directly. In the other groups the line 510
  record follows the 641, 664 and 678 records in compiler order.
  Require the path suffix and all line and column values to agree.
  The nearest of these four witnesses within 128 KiB identifies the
  group for each measured FDE. This is a placement hypothesis specific
  to this image.

## Checks

Compare 3,854 matching bytes before relocation and 3,918 after the
[earlier external slots](../RE-002-node115-thinlto-external-slots-link/).
Recompute all placements before comparing the partial images. The
memcpy and panic operands agree at 159 and 379 for every map key and
145 and 364 for every sequence element. Every other intermediate
byte agrees with the compiler input.

The final comparison gives **4,164 of 4,164 bytes** with no masks,
using 48 PLT32, 16 PC32 and 16 GOTPCREL fields. The eight CIEs and
unwind programs agree separately. None has an LSDA. Each one-byte
start shift fails. One-bit mutations at each compiler offset fail
or invalidate an operand. Moving each destination by eight bytes
gives 83 differences in 80 tests. All 2,080 alternate bindings fail
with 7,709 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-compound-writers-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
