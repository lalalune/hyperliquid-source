# RE-008 #3926 · consensus-04 · height-zero stake map

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested workspace based on `9651225dfb6366c13db798484589427be20bbe44`
with this packet and the accompanying src/node115-stake-predicate changes.
The packet's containing commit identifies the exact tested source.

## Scope

The prior RE-008-node115-saturating-stake-predicate native contract excludes
the high-bit-only sentinel. Its no_std library implements flat lookup and
folds, and src/main.rs provides a flat-only stdin TSV driver. The four
tests/unit.rs tests cover that API. The crate has no external dependencies.
The new src/tree_leaf.rs companion module and tests/tree_leaf.rs cover the sentinel
path for a null root or one leaf. The driver and flat contract stay unchanged.
RE-008-node115-consensus-staking-logic-byte-matches already covers the
predicate's compiler comparison. No additional byte registration is proposed.

## Observations

offline.txt contains focused Capstone rows with raw bytes. verify.py decodes
the three actual .eh_frame entries at the VAs from work/index/node-115-fde.tsv
and checks contiguous decoding, direct jump destinations and fallthroughs.
The seed catalogue has no inferred address entries. No masks were used.

* 4d3e217 calls 4e44c00. RBX saves its result. At 4d3e225 and 4e44cc2
  NEG overflows only on 0x8000000000000000. JNO skips the tree path in
  both bodies for every other word. The latter skip reaches the direct
  flat lookup call at 4e44da6. Selected keys come from 5138730.
* 4e44ccb loads map+8 and skips a null root. Map+16 supplies remaining
  height. 4e44cdf reads keys from root+0x60 with a u16 count at +0x13e.
  The two scaled LEAs make 20 times count. 4e44d21 compares query to slot
  for 20 bytes through the memcmp GLOB_DAT at 64dfb50. SETS, SETG and SUB
  encode negative, zero, positive as ff, 00, 01. RBP advances eight bytes
  before the positive loop and zero branch. Equality immediately enters
  4e44c60, adding [root+8+8*i] with carry saturation. Smaller and exhausted
  scans subtract one from height and take the borrow exit at height zero.
  A positive height instead permits loading a child at +0x140+8*i.
* 4d3e22a..4d3e24a builds tag 0/1 from root presence, zero cursor,
  root, height and remaining count (map+24 if present, zero otherwise).
  Stores at 4d3e2a2 place these at descriptor offsets 0,8,16,24,64.
  4d3e2df calls 4e406f0. Tag != 2 reaches 4e4075b. Zero count returns
  zero. With height zero the first step goes through 4e40876, setting
  index zero and cursor to root. Subsequent steps check index against
  +0x13e at 4e407be. With matching counts each reaches 4e408b6 then
  4e40780, consuming one word at +8+8*i and saturating on carry.
  Remaining count reaches zero before any parent climb.
* 4d3e2e4..4d3e302 splits doubled total via shift/add, multiplies
  selected by three with MUL, and uses CMP/SBB/SETB for strict unsigned
  2*total < 3*selected. Only AL is the native predicate observation.

## Inference and limits

The 88 bytes before the key area fit eleven weights and the next 220
bytes fit eleven keys. The API accepts a detached 320-byte image with
0..11 sorted slots. Lower bound implements the first equal hit proved
above. Equal keys are a path discriminator, without a constructor claim.
The count, shape and order checks are host admission policy. Even though
a null root suppresses the native count load, the API requires zero count.
The caller binds the image to its address word and supplies the complete
selected traversal. Assume stable readable spans, ordinary memcmp and
valid call frames. No native pointer access, tree construction, internal
nodes, iterator reconstruction, eligibility policy or full equivalence
claim. This comparison is static with derived value expectations. There
was no captured execution, compilation identity claim or gate change.

## Evidence

Change types: non-ui

Test results: Run from repository root on Boat Linux AMD64 with Rust
1.95.0, Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-008-node115-part-consensus-04-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-stake-predicate/Cargo.toml --target-dir work/stake04
```

Proof of change: offline.txt records release results for seven tests,
including all 12 sizes times 256 final query bytes against independent
linear lookup and clamped wide sums, high-byte count corruption, mismatched
counts, bad order, unsupported height, null root, saturation and a wide
tie. The duplicate case has weights 2U/3, 1, U/3-1 for U = 2^64-1.
A hit on the first key ties exactly. Adding the last key passes. The
verifier flips JE to JNE in a detached instruction and separately builds
a last-equal Rust mutant in work/. Its logged failure must show 1 instead
of 12297829382473034410. Temporary paths, timings and thread IDs vary.

An initial lib.rs re-export failed make verify because the prior packet
pins lib.rs. Restored that file unchanged. Consumers can include the
companion via the path declaration in tests/tree_leaf.rs with the original
crate providing Observation. It is not re-exported by the pinned library.
The first diff check also caught trailing spaces on two operandless rows,
fixed in the disassembly printer before recapture.
