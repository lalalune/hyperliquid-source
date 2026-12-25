# RE-005 #3912 · VoteGlobalAction direct pretty JSON

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and helper records from
`3ec973d625a1aced38545d4d46000651ed099323`. Component `action-wire`.
Static analysis only. Does the direct serializer reached by both a map
and an N/Q record reproduce the entire 6937-byte writer at 0x46b9320?

## Selection and evidence

* The FDE at 0xef4870 covers [0x46b9320, 0x46bae39). Within the caller
  [0x3677840, 0x3677c39), the loads at 0x3677878 and 0x3677998 select
  N and Q at 0x79cfe4 and 0x79cfe3. Each goes to 0x46708b0. The code
  emits colon and space, passes the serializer in RSI and calls the
  measured writer at 0x36779f2. A nonzero RAX takes the error edge at
  0x36779fa. The second caller [0x46216e0, 0x4621e2b) calls the same
  writer at 0x46219fd and tests RAX at 0x4621a02.
* Before comparing any bytes, the verifier follows compiler relocations
  from vote_rows through collect_map and from pretty_votes through
  collect_seq, Pending and the entry writer for Q. Both reach the same
  VoteGlobalAction::serialize symbol. These observations support a
  map and a sequence of N/Q records as the use sites. The original map
  container and Rust type names are unknown.
* The dispatch subtracts 20 from the leading word and uses index 77 on
  unsigned underflow. All 114 signed 32-bit entries at 0x7d701c select
  distinct instruction starts with the same relative offsets as the
  compiler table. The model maps 77 to DD at 0x46b954c and 110 to qqq
  at 0x46b936e. Literal comparisons include all 127 PC-relative strings.

## Reconstructed Rust

[build.sh](build.sh) applies the
[buffered tuple model](../RE-005-i3912-vote-gas-tuple/model.patch)
and [direct.patch](direct.patch) to disposable copies of the MIT
alternate action crate and RE-010-alt-action-serializers probe.
The lockfile, inline hints, temporary vendored sources and four-unit
ThinLTO profile follow the buffered tuple probe. The added roots use
serde_json::to_vec_pretty on a BTreeMap and a Vec. Scratch wrappers
model the observed argument layouts and method sharing. For example,
the optional UU numbers pass two words to 0x4732250. The HH mode
remains a pointer to 0x47323c0. The unvalidated newtypes delegate in
JSON. Other formats are outside this result.

The c18 trial in [offline.log](offline.log) merged two pairs of helpers
and produced 6900 bytes. Separating the numeric method calls kept
0x45946e0 apart from 0x4599a50 and 0x4733610 apart from 0x4734530,
producing 6932. Using a two-entry n/m map for Window preserved the two
word argument to 0x4596820 and reproduced the call followed by the
common success path at 0x46baa39. That trial gave 6925 bytes. Its only
instruction differences were in K. Retaining the Owner field method
as a callable function in the Applied probe made the compiler pass the
key u, length 1 and value to 0x4734000 at 0x46b9a65. The final probe
spans 6937. The auxiliary Applied type and retained method pointers
are code generation choices. No extra wire variant is inferred.
The trial ratios are instruction-sequence diagnostics only.

## Comparison and limits

Two fresh offline Rust builds produced identical [unmodified object
bytes](bodies.bin) and [comparison records](comparison.json).
Build A used the native jemalloc archive from a previous clean Cargo
build. B rebuilt that archive from the locked sources. Their symbol
hashes and linked placements differ. Both linked copies agree with
the unplaced section outside its compiler fields. The full STT_FUNC
agrees with the target at 5891/6937 bytes raw and 5797/5797 outside
285 four-byte RELAs with zero object operands and addend -4. The 128
PC32 fields cover the table and strings. All 157 PLT32 fields resolve
to 129 calls and 28 tail jumps. The 510-byte CFI programs agree after
excluding FDE headers and trailing DW_CFA_nop padding. There is no LSDA.

The 76 source helper symbols bind one-to-one to 76 distinct target
FDEs. The same build qualifies only 0x47330f0 and 0x4734750 outside
their own fields. All other helper extents differ. An independent replay
against the earlier registry compares the referenced compiler slices
for **all 76** disjoint FDEs, with 5 raw and 71 relocation-qualified
matches. The records include their previous source digests and owners.
Only the direct writer is proposed for new credit. Earlier records can
use different probes, placements and operand targets. For example,
the existing 0x4732250 record explicitly reports one different nested
callee. Matching individual bodies does not establish recursive call
closure, joint linkage, data placement, decoder behavior or whole-node
equivalence. The 7646-, 7624- and 7861-byte writers are controls.

## Reproduce

Use Linux x86-64, Rust 1.95.0, GNU patch and binutils, Python 3.12,
Capstone 5.0.7, pyelftools 0.32, hydrated #115 and the source inputs
above. From the repository root, with fresh work directories, run

```sh
p=research/work-items/RE-005-i3912-vote-direct-json
bash "$p/build.sh" work/direct-a
bash "$p/build.sh" work/direct-b
python3 "$p/verify.py" --builds work/direct-a work/direct-b --registry
python3 "$p/verify.py"
python3 tools/run_tests.py --only tests/test_action_wire_vote_direct_json_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two builds may both compile the native archive. The logged run
also gives the optional override and its exact archive digest.
The registry switch accepts a separate checkout root for the cited
helper records. The default replay checks the archived writer, target,
callers, CFI and referenced addresses. Rebuilding also verifies the
input hashes, source symbols, ELF fields and final links. Negative
controls cover truncated and extended extents, an opcode change,
three sibling writers, a changed literal, a table swap, an incorrect
helper and all 285 independent operand redirects. No node code runs.
