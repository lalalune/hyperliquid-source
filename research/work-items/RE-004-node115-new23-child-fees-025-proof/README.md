# RE-004 #3913 · FeeRow.T entry binding to node115-fee-bucket

Worker new23-child-fees-025. Linux x86-64 node #115, static offline,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

The [fee row model](../RE-004-fees-user-row/user.rs) used
`L1Map<u64, [u64; 6]>` for T. The [child comparison](../RE-004-i3913-b-bucket/)
identified two sparse writers but left their lower callers open. This packet
binds the value in a T pair to those writers. In particular a zero bucket
contributes an empty map or array as the second element, unlike six explicit
zeros. That consequence follows from the child omission rules.

### Observations

ELF VAs. The eleven bytes `user_states` referenced at 0x56799b2 precede
the +0xb0 collection passed to 0x528ece0. Its call at 0x528f27b reaches
0x54990e0. The row tests +160 and writes one byte T via 0x5499458.
The tag-2 iterator stores a pointer based on +168 and stride 56 at
iterator +8. The call at 0x5499587 supplies that iterator in RDX.

* 0x5280260 copies the first 16 bytes to stack +0xd0. The nonempty
  first span loads R13 from +0xd8, advances by 56, and forms RBX = R13+8.
  On the direct pair path 0x5280523 stores fixarray(2). A qword loaded
  from R13 enters 0x531f560 in RDX and reaches 0x57d00b0. A nonzero
  high half selects 0x57d08e0, which emits cf and a byte-swapped qword.
  On success 0x528062a passes RBX in RSI to 0x549b060.
* Independently 0x5498990 writes inline T and walks the +160 field via
  0x52c82b0. At 0x52c8495 RDX gets entry+8 and RSI gets the base at
  0x52c84bf. In 0x5318360 RBP saves the value pointer. 0x53206b0
  dereferences the key for 0x57cfd20. The call at 0x5318498 uses the
  saved pointer for 0x549a720. Both value writers load entry offsets
  8,16,24,32,40,48 and have six unsigned calls. Inline key immediates
  agree with independent RIP-relative bytes V,U,C,r,F,T in order.
* The registered foundation collect_seq at 0x5280260 differs at 78/1631
  bytes from the existing Wave 20 rebuild, all inside 22 relocation
  fields. Three PLT32 fields (+607,+775,+977) resolve to the pair,
  key helper and borrowed bucket respectively. The +607 alternative
  is a static edge only. The child source excerpts in the prior packet
  agree raw at 1194/1254 and 611/677. See [offline.log](offline.log)
  for all differing offsets, field bytes and FDE boundaries. No new
  compilation excerpts, placement, masking outside recorded fields or
  linked identity claim.

### Interpretation and limits

Coordinator candidate for an existing-window semantic binding is
`user_states.T -> sequence of (unsigned 64-bit key, UserFeeBucket)`.
The wire evidence supports this model. Original key newtype, economic
units, field meanings, other iterator variants and execution frequency
remain open. The verifier checks selected CFG paths with returning calls,
not all feasible paths or indirect callers. FDE records are read directly
using this image's PC-relative sdata4 encoding at indexed addresses.
No window or gate credit. Only this README, verifier, log and manifest
change. The existing child uses serde derive and rmp-serde, with
tikv-jemallocator in its build driver. No production dependency inference.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0.
Use the existing #115 FDE index. Controls corrupt the extracted T byte,
shift the payload by a word and substitute the owned call destination.
The original ELF stays read-only.

```sh
set -eo pipefail
p=research/work-items/RE-004-node115-new23-child-fees-025-proof
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/025cargo" cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-fees/bucket-codec/Cargo.toml
```

Both child tests passed (64 presence masks and unsigned widths).
On f9da05f51b make verify failed on the unrelated nonce.rs packet digest.
On ef3b0818fe make doctor and make verify passed. Full integration tests
are left to the reviewer.
Packet replay base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.
