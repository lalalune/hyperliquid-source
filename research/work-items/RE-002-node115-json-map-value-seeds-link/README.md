# RE-002 · JSON map value seeds

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 16 remaining [Wave 14](../RE-002-node115-ser-encode-wave14-census/)
`MapAccess::next_value_seed` windows use the same 189-byte compiler
section. Raw agreement goes from 2,785 to 3,024 of 3,024 bytes with
64 placements. No masks, new ranges or first-party credit.

## Placement evidence

The two post-LTO aliases have identical bodies and typed references.
The original Wave 14 representative calls `peek_error` and has a
seed-specific call labelled `deserialize_string`. This second symbol
does not establish the original seed's concrete type. The caller
specialization has a compatible calling sequence for multiple
deserializers. Only its complete bytes are measured here.

Verify the [key and element tests](../RE-002-node115-json-container-lookahead-link/)
and [error constructors](../RE-002-node115-json-reader-error-copies-link/)
against the target. Six pairs of external lookahead FDEs agree on
a local 102-byte `peek_error`, the reader path at line 570 column 9
and an overflow panic slot. The probe's [source location](../RE-002-node115-serde-json-release-sites/)
can differ. No version or location-data equality is claimed.

Exclude all measured bodies from witness generation. Find candidate
direct calls to those helpers in 2,638 other FDEs. Require decoded
calls to the matched key, element and error functions and an indirect
call through the same panic slot. This gives 625 candidate tuples of
error, nested deserializer, reader location and panic slot. Retain
the [outside sites and scores](linked-comparison.json). The outside
callees remain uncredited. Their full semantics are unresolved.

Apply signed 32-bit symbol plus addend minus field address to each
zero compiler operand. Each caller has one exact result across all
625 trials. All 9,984 alternatives fail full comparison. Each of 64
individual eight-byte binding shifts changes the output. Reject every
one-byte compiler alteration or require a resulting mismatch. Both
one-byte start shifts fail for each body. Check the complete unwind
extent and placed CIE and FDE bytes.

## Offline replay

The [offline log](offline.log) uses two independently retained
serialization harness build directories. Python 3.14, Capstone 5.0.7,
Rust 1.95.0 and cached locked dependencies suffice. Only static
analysis runs on the target.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-value-seeds-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
