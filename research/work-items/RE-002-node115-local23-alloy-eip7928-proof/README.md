# RE-002 #3929 | Node #115 EIP-7928 Header map reader

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout `60f37a3dbb139b1a97a439870818732b3143ad35`. Scope is this
vendored-crates evidence packet only. All addresses are ELF virtual addresses.

## Question and source boundary

How does the node distinguish an absent access-list commitment, a null value
and a repeated map key? Prior work in
`research/work-items/RE-002-node115-deps-wave-alloy-serde` left the two
large Header decoders unmatched. The serializer packet
`research/work-items/evm-block-header-vec-serializer-115` gives a layout
cross-check. Here the binding comes from the reader's numeric dispatch,
duplicate diagnostics and actual output stores.

The MIT OR Apache-2.0 comparator under `src/node115-db/vendor/` is
`alloy-eip7928-0.4.13`. Its `src/block_access_list.rs` lines 429–433 return
the empty-list constant on the empty branch of the RLP-enabled method.
`alloy-consensus-2.1.1/src/block/header.rs` documents the same constant
but declares field 21 (zero based) as a defaulted Option<B256>. An empty
list's commitment is a value. Missing the field does not synthesize that
constant. The verifier pins these independent source inputs in offline.log.
The earlier harness patches in 0.4.13. Neither this build choice nor the
0.4.3 lead identifies a target version. The Header can consume a supplied
hash without calling alloy-eip7928 at all.

## Target observations

* In the 19,719-byte range starting at 0x1a9ef20, a fresh positive fixint
  key at 0x1a9fc12 takes the DL=0 route. The indirect call at 0x1a9fc84
  uses R_X86_64_RELATIVE slot 0x64e3c08, addend 0x34a2ea0. That callee
  returns tag 9 and clamps the index to 23. With key 21 the signed
  table entry at 0x54a69c + 21*4 selects 0x1aa056a. Slots 20 and 22
  go elsewhere. The field identity follows independently from the
  non-2 branch to 0x1aa2374, which names the 19-byte blockAccessListHash
  at 0x5ca66c and uses the duplicate-field format at 0x43351a.
* The low byte at rsp+0x70 starts at 2. The first occurrence calls
  0x22a6060 at 0x1aa0580. Marker 0xc0 produces two zero bytes. The
  non-nil success path after 0x1b09800 produces 00 01 followed by
  two 16-byte chunks. Outer tag 1 branches to 0x1aa13da. On success
  the inner tag replaces 2 before the loop backedge. Thus even nil
  counts as seen. At 0x1aa29c1 the still-unseen state defaults to 0.
* For a present value the verifier traces overlapping copies through
  rsp+0x400, +0x4d8 and +0x4d0 to the final 33 bytes of the 0x300-byte
  staging area at rsp+0x8e0. The tag lands at relative +0x2df and
  payload bytes 0 through 31 at +0x2e0 through +0x2ff, in order.
  The output call at 0x1aa1285 resolves through GLOB_DAT to memcpy.
  Payload bytes for an absent value have no asserted meaning.
* The disjoint 18,263-byte reader at 0x1e7a3e0 initializes r13b to 2,
  checks it at 0x1e7ac0d, names the same field via 0x5d3cec on the
  duplicate path, and clears an unseen tag at 0x1e7d771.

MessagePack and Option names are inferred from marker handling, the source
and the diagnostics. The proof checks selected blocks, assuming the normal
map path and successful intervening field checks. It does not model every
CFG edge, nested value validation, or the second reader's complete ABI.
No direct list producer, crate ownership, feature set, compiler profile or
whole-body equivalence is claimed. A next discriminator would be a
verified producer call feeding this field from actual account changes.
No gate changes.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 Intel syntax.
The script reads section-relative data and signed PC-relative FDE ranges,
logs raw body hashes without normalization and decodes instructions statically.
It rejects two in-memory corruptions after digest validation. Redirecting
slot 21 to requestsHash fails the name check. Shifting the last word store
back one byte fails the payload origin check. No target execution or build.

```sh
P=research/work-items/RE-002-node115-local23-alloy-eip7928-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```
