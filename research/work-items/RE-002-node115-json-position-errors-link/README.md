# RE-002 · JSON error position helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstruct seven Error::fix_position copies using the
[Wave 5](../RE-002-node115-thinlto-wave5-census/) w5_serde_http
objects. The two candidate symbols have identical 85-byte compiler
bodies. Verify their equality to both the [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
and [Wave 20](../RE-005-node115-wave20-serde-json-b-census/) raw
inputs. Keep six Wave 13 IDs and the Wave 20 ID at `0x2cf8390`.

## Placement

Exclude the seven [measured intervals](windows.json) before collecting
22 uncredited functions. The [report](linked-comparison.json) retains
both compiler aliases and the reader-to-error relationships.

* Each of two compiler peek_invalid_type methods names both
  fix_position and its matching Deserializer::error method. In
  each case the fixer's own call names the same builder. Rebuild
  seven disjoint 775-byte readers. Their two parser edges agree
  within each function. Their fix and builder calls establish the
  pairs at offsets 754 and 561.
* A further 833-byte reader uses a different parse-string helper.
  Its two integer calls agree, the invalid_type slots match those
  of the other readers and a 102-byte peek helper immediately
  precedes the fix call. Decode the two direct edges separately.
  This is the evidence for the second copy at `0x2cf83f0`.
* Decode each 71-byte builder at its FDE start. Its
  [position_of_index](../RE-002-node115-json-read-positions-link/)
  and [Error::syntax](../RE-002-node115-serde-json-helper-link/)
  destinations match complete linked bodies. The unwind edge
  agrees with two external consumers. The consumers' four
  deallocation calls use a single slot.
* A further 85-byte copy at `0x1778060` belongs to the registry's
  [constants compilation unit](../RE-001-node115-first-party-wave4-consolidation/).
  The earlier raw compiler slice agrees byte for byte. The
  separate 775-byte reader at `0x1776910` and 298-byte unit visitor
  at `0x1776f50` independently call the same builder and fixer.
  Reconstruct all 85 bytes at this additional address. Keep it
  uncredited and leave the existing classification unchanged.

## Checks

The seven measured functions have 484 matching bytes before
placement. After 14 PLT32 and 14 GOTPCREL fields are applied all
**595 of 595 bytes** agree without masks. Preserve the actual CIE
and FDE pointer differences and verify the unwind programs,
personality slot and seven 12-byte LSDAs separately. Every single
bit mutation at each compiler offset fails or invalidates an
operand. All one-byte start shifts fail. Moving each destination
by eight gives 28 differences in 28 trials. All 140 alternative
bindings fail with 471 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-position-errors-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.

## Registration replay

The Wave 20 consolidation at 866d6e3f4 rejected this substitution
with `registered Wave-20 windows differ from the merge plan`.
Its replay now pins the report and code digests and checks the original
body, controls and result for the 85 bytes at 0x2cf8390. The other six
entries belong to the earlier JSON census.
