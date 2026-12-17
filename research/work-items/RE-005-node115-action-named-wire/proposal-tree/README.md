# RE-005 #3912 tree-backed proposal votes

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 402c19c8d4384d1bbe1ea74cd5b0e71d0f871482.

## Reproduce

From root run `bash research/work-items/RE-005-node115-action-named-wire/proposal-tree/test.sh`.
tests.log includes tool versions and both offline locked Cargo profiles
with the checkout prefix removed. Recreate tree.asm with

```bash
objdump -d -Mintel --start-address=0x23856c0 --stop-address=0x23858e8 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'
```

## Evidence

Static only. target.log gives ELF VA FDEs and body hashes. See sibling
proposal-votes/ring.asm for the sentinel branch at 0x2d573a1, count
load at 0x2d573b5 and iterator call at 0x2235a23 before the common
pair call at 0x22359ab. The existing node115-w20-sysroot-mono-23856c0
iterator descends left via +408 and ascends via +176 using the index
at +404 against parent length +406. On returning an internal key it
prepares the next child at +416+8*i. At 0x2385891 the returned key is
node+184+20*i and value node+16*i. In-order traversal follows from
these operations. Key comparison during construction remains unknown.

## Implementation and comparison

Previously only deque input was implemented. Independent append_vote_map
in src/node115-governance-codec/src/proposal.rs uses BTreeMap with an
explicit byte-order precondition. Cargo.lock unchanged. The sibling
pair probe and ring IMUL model provide synthetic storage and helper
models. In both modes 12/12 tree wires equal the corresponding rotated
ring, including 15/16 entries and two internal separators. Rust inserted
keys in reverse and matched 12/12 per build. 24/24 injected helper
failures retained expected prefixes and error words. Overcount by one
reached 0x23858d1 before the indirect panic call. Three mutations
(key base, value stride, right edge) changed results.

## Results and limitations

No native execution, tree construction, deep trees, panic implementation,
allocator fidelity, compiled comparison, masks, new registration or gate
claim. At the base revision make doctor passed, make verify failed on
src/node115-risk-candidate-scan/lib.rs digest and catalogue-check reported
stale README.md. Next resolve the proposal end writer at 0x226cf70.
