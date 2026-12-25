# RE-001 i3924: node_artifacts L1Map<Address, Address>::from_unique_rows (0x1506c80)

Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3924 (found on the
action-dispatch-p01 part list; the code is first-party foundation, see Owner).

**Result.** The complete FDE 0x1506c80..0x1506e3f (447 bytes) is reproduced by a Rust 1.95.0 ThinLTO build of the committed
node_artifacts harness (copied from RE-008-alt-state-type-decoders/harness/artifacts) with one source change: the duplicate-key
scan is rows.array_windows().any(|[a, b]| a.0 == b.0) instead of rows.windows(2).any(..). Length equal, all bytes outside the
7 relocation fields equal (421 raw-equal), unwind program equal, exception table (28 bytes) byte-identical. verify.py replays this
from records.json and bodies.bin; offline.log has the raw output.

## What the function is

Observed in the node body: a 40-byte row Vec is sorted by a 20-byte key (insertion sort below 21 rows, the stable driftsort through
the GOT above), neighbouring keys are compared with pcmpeqb over 16 + 4 bytes, a duplicate returns the None niche
0x8000000000000001 after freeing the rows, more than 64 rows go to the BTreeMap from_iter at 0x1533450, otherwise the Vec becomes a
VecDeque and VecDeque::shrink_to (0x152e610) runs. Its only callers are the registered L1Map visitors 0x150dc30 (visit_map) and
0x150df90 (visit_seq) of node_artifacts (harness-rematch-06). In the harness the only L1Map is NodeArtifact.vts:
L1Map<Address, Address>, so the stand-in row type is (Address, Address).

## Checks

- verify.py: the comparison of RE-001-i3924-kind-lists-l1map-extend (equal length, equal outside relocation fields, every field
  resolves to the address bound in cases.json, unwind equal, LSDA equal). The bound addresses were read from the call operands of
  #115 itself and are checked for consistency, not derived independently. records.json referents: insertion_sort_shift_left
  (0x14c6b40), driftsort_main (0x152d870) and VecDeque::shrink_to (0x152e610) have equal bodies in the same build; the BTreeMap
  from_iter (0x1533450) does not (373 bytes built, 681 in the node), so that one binding rests only on its call site.
- verify.py --controls: corrupted inputs are rejected (6 rejected, 3 not applicable).
- control.py (negative result): with the windows(2) scan the same build gives 453 bytes; the extra 6 bytes are movdqu/movdqa in
  place of movups/movaps on the result copy.

## Owner

foundation: the callers are the node_artifacts L1Map deserializer windows registered under foundation. Not action-dispatch credit.

## Unknowns

- Type names are stand-ins; any 20-byte key with byte-wise Ord and a 20-byte value of alignment 1 compiles to this body.
- The name from_unique_rows is the harness's.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-i3924-node-artifact-votes-ctor/verify.py --controls
    HLM_TARGET=/tmp/hlm python3 -B research/work-items/RE-001-i3924-node-artifact-votes-ctor/verify.py --rebuild
    python3 -B research/work-items/RE-001-i3924-node-artifact-votes-ctor/control.py /tmp/ctl

Everything is built offline from vendored crates; nothing captured is executed.
