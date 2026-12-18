# RE-008 #3926 · How are concise messages released after conversion to JSON?

Consensus, Linux x86-64 node #115. All addresses are original ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1 plus the listener certificate checker in 546a81b756.
Partial static evidence. No denominator, milestone or execution claim.

## Observations

[Raw results](offline.log) include call operands, literals, unwind records,
symbol names and all displacement fields. [Records](census.json) give the
FDE, CIE and LSDA addresses, both hashes and differences for each extent.
[Object functions](bodies.bin) are concatenated unchanged in table order.
The correspondence to consensus uses the [JSON serializers](../RE-008-node115-consensus-json-value-serialize/README.md),
[batch 32](../RE-008-node115-consensus-identity-batch-32/README.md)
and the [QC output path](../RE-008-i3926-consensus-ownership-qc-summary-consumer/README.md).

* In 0x4eca000..0x4eca5cf, the call at 0x4eca04c reaches the
  sender/msg serializer. Calls at 0x4eca063 and 0x4eca5a4 release
  the received value. The OutMsgConcise serializer call at 0x4eca150
  pairs with releases at 0x4eca167 and 0x4eca5bc. Both drops can
  transfer to the same block cleanup and walk the same map iterator.
* With H = 2^63, the received drop skips words at least H+7.
  It delegates nonnegative capacities and H+1 to block cleanup.
  Outgoing uses nonnegative capacities for Block, H for a sequence
  of 32-byte entries and H+3 for the timeout certificate.
  The block drop releases a vector of 20-byte signers, then reads
  the optional certificate at +96. H selects the tree, H+1 skips the
  release and ordinary nonzero capacities scale by 32.
* The round-change branch at 0x4eca0df calls 0x4d52430. Its serializer
  at 0x4ec9310 sends reason through 0x5112bb0 to 0x4ec9dc0.
  The field operands pair suspect with +1, last_vote_round with +8,
  proposer with +16 and next_proposer with +88. The drop checks the
  leading tag and then inspects each proposer. Tag 16 releases two
  buffers, tags 19 and 32 one each. Zero capacity skips a free.
  0x4d52430 performs the releases inline and calls 0x4df84a0 on unwind.
* At 0x57e8898 the summary consumer reaches 0x4ec7a00. The latter
  calls the seven-field block serializer at 0x4ec7a17 and releases
  the input at 0x4ec7a29 or 0x4ec7af9. It tests the result against H+5.
  On error it stores H in the output temporary and frees a 40-byte
  error allocation after variant-specific cleanup. The success path
  copies a 72-byte value. Both paths call 0x4ec7b10 at 0x4ec7ac3.

## Implementation and comparison

[model.rs](model.rs) tests nested enums and map destruction. The
[summary model](summary.rs) uses a lazy JSON null fallback followed by
recursive abbreviation. Its string helper is reused from the MIT
[liner packet](../RE-008-node115-consensus-liner-abbreviation-bytes/src/main.rs).
Field names follow the target serializers. The shapes, including the
inert enum payloads, map representation, proposer variants and string
ownership, are inferences. Only the destruction and conversion windows
below have compiled evidence here. The probes do not define wire formats.

| Complete FDE, end exclusive | Model | Raw equal bytes | Equal outside RELA | Equal after placement |
|---|---|---:|---:|---:|
| 0x4df82d0..0x4df83ab | Block | 208 | 207/207 | 219/219 |
| 0x4df83b0..0x4df849b | Received | 224 | 223/223 | 235/235 |
| 0x4df84a0..0x4df8559 | Change | 169 | 169/169 | 185/185 |
| 0x4df8940..0x4df8a1b | Outgoing | 208 | 207/207 | 219/219 |
| 0x4d52430..0x4d52502 | serde_json::to_value | 184 | 182/182 | 210/210 |
| 0x4ec7a00..0x4ec7b0c | Block summary conversion | 229 | 224/224 | 268/268 |
| 0x51dcbd0..0x51dcf7a | Existing alloc iterator | 906 | 906/906 | 938/938 |

Six candidates, zero raw-equal bodies, six relocation-qualified, zero
unmatched over those six. The dependency specialization at 0x4d52430
is allocated to vendored-crates. Five first-party candidates total 1,126
bytes. The iterator has an existing sysroot row and receives zero new
credit. Its exact symbol is the destination in all three map drops in
the four-unit build. The checker verifies the two navigate.rs Locations
including line, column, length and path, RELATIVE slots for sized
deallocation, panic and unwrap, and the unwind PLT import.

Only four-byte PLT32, GOTPCREL and PC32 fields with addend -4 are
masked. The independent placement check writes endpoint minus field
VA minus four into a copy. Every original byte must then agree. The
[checker](census.py) uses the [certificate packet](../RE-008-node115-listener-certificates/compare.py)
for frame parsing and comparison, excluding personality displacement,
record links, relocated starts and LSDA addresses, and trailing CFI zero
padding. FDE lengths, augmentation sizes, CFI and the object LSDA spans
at the target addresses agree. Tests reject a wrong endpoint per function,
a one-byte truncation or extension and every single-byte low-bit mutation.

## Reproduce

Run from the repository root on x86-64 Linux with rustc and Cargo 1.95.0,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh)
uses the locked offline Links and JSON harnesses for dependencies.
The Rust probes use ThinLTO, opt-level 3, overflow checks, PIE, inline
threshold 225 and four units for destruction or sixteen for each JSON
probe. Two builds must agree. No node, visor or probe is run.

```sh
d=research/work-items/RE-008-node115-concise-cleanup
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/concise-check.log
cmp "$d/offline.log" work/concise-check.log
```

Two units leave the block drop at 219 bytes with a different predicate
order and shrink to_value to 53 bytes. In the summary conversion,
unwrap_or_default gives the same length but swaps the load and store
at +0x39, differing at six bytes outside RELA. Lazy fallback matches.
This distinguishes code generation, without establishing unique source.

## Limits

No joint link. The JSON builds duplicate cleanup code. The checked
unwind destinations for Change and Block have the same object bytes as
the respective four-unit drops. Other helpers still differ in these builds.
The round serializer is 393 vs 504 bytes, block serializer 529 vs 640,
I/O error drop 173 vs 209, recursive formatter 364 vs 1,236.
Prior serializer evidence stands separately. The indirect I/O destructor,
vtable contents, full exception tables and image layout remain open.
Next compare object collection and array traversal in the recursive formatter
with the iterator adapters in separate codegen units.
