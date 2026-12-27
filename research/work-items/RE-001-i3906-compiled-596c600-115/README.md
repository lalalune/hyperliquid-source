# RE-001 #3906 · Which value layout predicts the key loads at 0x596c600?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against 3a2ab957b183a2955a8848616ff36a956d078d9c.
Checked relevant changes through 8bf9867cbffe32a5f335b85e251438a00fc1a71a.
Addresses are ELF VAs. Subtract 0x1000 for .text file offsets.

## Result

Changing just the value type in reader.rs from EvmUserState to VaultUserState
recovers the order of all twelve scalar key loads and improves exact load
encodings from 0/12 to 9/12 at corresponding instruction ordinals.
The first ten instructions after the key error branch are five load/spill
pairs. All 45 bytes at [0x596c7c1,0x596c7ee) equal reader+0x21e..0x24b
without masks or relocation fields. The EVM build fails this comparison.

| Observation | Focus | Sibling control |
|---|---|---|
| FDE | 596c600..596caf5 | 5973d20..5974265 |
| Caller and alternate sequence visitor | 4bffc10 → 59caea0 | 4ab9ef0 → 59b85c0 |
| Sequence tuple → value, also called by map | 4bc8ec0 → 4973dc0 | 491d0d0 → 4ba2ce0 |
| Shared map and sequence row constructor | 4dbdc20 | 4dbcd40 |
| Compiled row bytes and observed hint cap | 72 and 14563 | 56 and 18724 |
| Value error test relative to return buffer | u32 at +36 equals 0 | u32 at +0 equals 1 |
| Scalar key indices in load order | 11 6 5 4 3 2 1 0 10 9 8 7 | 11 0 6 5 4 3 2 1 7 10 9 8 |
| Key bytes held across value call | 1/r15d, 0/r12d, 7/r13d | 10/r15d, 9/ebp, 8/r14d |

Both maps call 0x479cce0. Each compiled variant predicts only its own
column's cap, error test and order. The focus value helper calls 0x4bc4210,
reads Time twice and Ntli once. The second Time call at 0x49740a3 supplies
r13d from rsp+4. Its successful output store at 0x4974caf is at +36,
the very word tested by the map and written at row +60 by 0x596c750.
This supports the vault layout with two dates and a nonzero date word in
the second one. Type names and field meanings remain inferred.

## Method and limits

The model follows the MIT row layouts in research/work-items/
RE-001-node115-l1map-rmp-visitors-evm-user/harness/l/src/
(lib.rs, trackers.rs and book.rs), flattening single-field wrappers.
Compare RE-005-i3912-l1map-rmp-visitors for the vault sequence instance
and RE-002-node115-elf-rmp-message-readers/types/src/message.rs
(at_1949fc0) for the four fields. The loop follows serde_core 1.0.229
next_entry_seed and rmp-serde 1.3.0 MapAccess. The replay extracts the
vendored Error and Marker definitions into scratch under their existing
licenses. Decode is a test interface for opaque calls. Its dispatch and
the standard vector allocator differ from the linked node. No Cargo build.

Both builds spill all twelve scalar loads through eax. The remaining three
focus encodings are exactly indices 1, 0 and 7. The final eight bytes use
rbp instead of r14. Separating the nested key match into a let binding
also lost the order in development. Next test the vault layout in the
original cross-unit allocation harness.

RE-001-node115-alt-hinted-string-rows-5981140/README.md reports 19 differing
bytes with EVM rows across a group of readers. It supplies no per-address
object for this gap. This experiment cannot assign or reduce that count.
The EVM and vault builds measure 1591 and 1494 bytes against 1269 here.
Both are extent mismatches. No aligned whole-body score, identity credit,
helper closure, vtable, linked data, unwind equivalence or gate change.
Foundation identity remains false.

## Offline replay

From repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2) on PATH,
Linux x86-64 target installed, Python 3.12, Capstone 5.0.7 and pyelftools
0.33. Tested twice on macOS arm64. No linking or node execution.

    set -e
    P=research/work-items/RE-001-i3906-compiled-596c600-115
    (cd "$P" && shasum -a 256 -c MANIFEST.sha256)
    T=$(mktemp -d)
    python3 -I "$P/replay.py" . > "$T/run1"
    python3 -I "$P/replay.py" . > "$T/run2"
    cmp "$T/run1" "$T/run2"
    cat "$P/baseline.log" "$P/candidate.log" | cmp - "$T/run1"

baseline.log contains the node observations and fresh EVM control.
candidate.log continues the same run with the vault build, crossed tests,
a swapped-order control and all 45 single-byte flips. The logs include
the full body hashes, compiler switches and focused raw instructions.
Only the two map FDEs are decoded in full. Other edges are site checks.
