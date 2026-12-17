# RE-008 #3926 · Variant-zero block size through allocation request

Consensus, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base cfbbd92f04f73042c6cc33638338702a7276cbc0. MIT. From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/variant-zero-size/check.sh`.
[Offline log](offline.log) records versions, ELF VAs, raw instructions,
selected FDE extents and hashes, fixture identity and both builds.
Only rebuilt code runs. Cargo.lock and dependencies unchanged.

## Observed edges and inference

At 0x5823ddf the counter is initialized to one. Signed table slot zero
at 0x935c44 resolves to 0x5823df8, calling 0x5967290. On status eight,
0x5823ea0 reloads the counter, rejects its sign bit and passes a
positive size to the indirect call through 0x64df480. The next stores
and writer path support interpreting this as a buffer allocation.

The size helper counts 20 address bytes, length and 32 per hash,
then calls 0x4ecacb0 for zigzag seconds and compact u32 nanos.
The two discriminator references resolve to u32 zero at 0x459e6c and
one at 0x45a05c. Simple selects the certificate at +32. Composite
sizes round, primary, the sibling timeout-size path and 0x4e05550
(one byte, then a certificate if present). At 0x59668d0 five integers
precede the raw hash and either 0x5201150 or 0x58275b0. Both count
a prefix and 20 per signer. Tree counts two groups of four words via
0x58223d0 then increments once. Ring uses 0x5967f70 for the same total.

## Reconstructed behavior and checks

Previously serialize_variant_zero grew from one byte. Now
src/node115-certificate-caller/src/{size,lib}.rs compute the requested
capacity first, combining repeated hash adds with checked multiplication
for valid slices. Normalized timestamps retain the established projection.
Invalid nonempty ring extents return None during sizing and panic in the
infallible serializer. This is a host guard outside the valid input model.

Debug and release each matched 18 independent stored lengths, bytes and
digests across both parents and optional states, plus 11 caller tests.
The Python Crypto module was unavailable for regeneration. fixtures.py
binds the checked-in JSON to a scratch copy of the existing oracle test.
New tests/size.rs compares ten frames at five counts including simultaneous
prefix growth at 251, excludes a wide dead slot and rejects two malformed
rings. The timeout-size replay runs first, including overflow controls.

Unresolved indirect allocation/error behavior, native ABI and other
variants. No compiled match, masks, registration or gate requested.
Next trace the post-write length and buffer handoff to the digest caller.
