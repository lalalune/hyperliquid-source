# RE-008 #3928: native epoch descriptor signer scan

Component: staking. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `71c098885a37a2f97d55cabb4dd42f4412df89a6`. Addresses are ELF VAs.
New implementation: `EpochLookup::contains_signer` in
`src/node115-validator-epoch-ring/src/membership.rs`. Independently authored MIT
Rust; no dependencies or copied inferred private source.

## Missing operation and overlap

The existing epoch-ring API selects a native 48-byte snapshot descriptor and
admits a **32-byte validator key**. It did not provide the **20-byte signer**
scan of that descriptor. The owned `src/node115-staking` Snapshot already has
this logical operation; it does not traverse a native descriptor/resolver.
The new operation composes directly with `lookup_epoch` and handles both
native storage representations without allocating or converting to owned rows.
The old crate fails to compile the new fixture driver with E0599 (no method
`contains_signer`); the new crate passes it.

Reviewed catalogue component/seed records: the staking implementation path is
owned, and seed-candidates.json has no inferred reference-address seeds. The
existing batch-3 caller comparison and the preceding search/tree packets are
reused as target grounding, not new coverage. Action-wire already recovered
`0x36dae30` error-drop layout; its reconstruction is not duplicated here.
Initial latest-main inspection was `42a0081a4`; the final fetch and source
comparison are recorded in validation.txt. No gate/registry changes.

## Reproduce offline

From repository root, Linux x86-64, rustc 1.95.0, Python and Capstone:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-native-signer-scan/replay.py
cmp research/work-items/RE-008-i3928-staking-rebuild-native-signer-scan/comparison.json work/worker36-native-signer-scan/comparison.json
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/worker36-epoch-ring-target" cargo test --offline --locked -j 2 --manifest-path src/node115-validator-epoch-ring/Cargo.toml
```

The no-argument replay writes only ignored work/. It authenticates the whole
ELF, compiles the established caller/search and tree probes twice, checks
actual object relocations, and compiles/runs the new Rust implementation and
three source mutations. Captured node code is only read/disassembled, never
executed or emulated. Compiler CGU partition 16 for the historical caller is
not Cargo parallelism; builds are sequential, Cargo jobs are at most two.
Exact input hashes, tool versions, raw compiler bytes, flags and relocation
records are in comparison.json. Focused original instructions are in
original.txt; original test output is offline.log. Rust core/alloc code in the
compiler probe retains its upstream license.

## Binary observations and implementation

Complete caller FDE: `0x36c8430..0x36c8776` (838 bytes). It selects the epoch
at state +0x58, calls search `0x4551810..0x455192b` and scans selected members.
The new method starts at the selected descriptor; it does not recover the
outer state ABI. Its return value matches the caller's boolean reduction.

- Ring descriptor: capacity +0, pointer +8, head +16, live +24. Native code
  subtracts capacity from head once when needed, divides the live traversal
  into at most two spans, and steps by 104 bytes. Signer bytes are row +64..84.
  Empty live length returns false without reading row storage.
- Tree sentinel: capacity `1<<63`; root +8, height +16, total remaining +24.
  A null root forces an empty scan even if the other words are nonzero.
  Complete iterator FDE `0x37c5530..0x37c5759` supplies the layout: node count
  u16 +0x482, parent pointer +0x160, parent edge u16 +0x480, child pointers
  +0x488 + 8*i. Values start +0x168 with stride 72; signer is value +32..52.
- Exhausting a leaf climbs to its parent's edge-index value. After visiting
  an internal value, traversal descends its right child's left edge. The
  remaining count limits yielded values. The safe implementation expresses
  these transitions directly with slice reads and resolver calls.
- Caller `0x36c867d..0x36c86b5` compares sixteen plus four bytes, ORs each
  equality into the accumulator, and continues independently of a hit.
  The ring fast path `0x36c86f0..0x36c872f` does the same. The implementation
  therefore keeps scanning after a match.
- Missing epoch constructs error 0x9b; absent signer constructs 0x2b. The
  action-wire error-drop packet maps both to the plain-return block
  `0x36dafea`; this method returns false without constructing an error object.
  Error-drop names/layout and unrelated error variants are not recovered here.

## Compiler grounding and controls

Two builds reproduce the prior caller's 826/826 bytes outside three four-byte
PLT32 operands (raw 829/838), and all 283 search bytes without masks. The
actual destination operands reach search, iterator and error drop. Two other
builds reproduce the complete iterator's 537/537 bytes outside its four
four-byte relocations (raw 537/553), including both Location objects, filename
relocations and the unwrap GOT slot. Existing corruption controls reject 537
iterator byte edits, four redirected operands, four wrong addends and eight
Location changes; the search comparator rejects all 283 single-byte changes
and three redirected caller edges. These are supporting prior windows, not
byte-identity credit for the new safe-view code.

New deterministic Rust checks:

- 47,060 ring comparisons: lengths 0,1,2,3,11,12,33, spare capacity 0..2,
  every head, normalized and once-capacity-offset heads, duplicate signers,
  hits/misses, and changes at signer bytes 0,15,16,19.
- 1,720 tree comparisons: leaf widths 0,1,11, internal widths 1,2,11,
  heights through three, internal-node values and parent climbs, every prefix
  of the iterator count, repeated signers and misses. Fixtures have explicit
  parent links/edge indexes. A separately retained ordered signer vector is
  the answer oracle, using ordinary membership independent of traversal.
- Outer epoch selection composed with the scan; missing epoch and null root
  must not call the resolver. Host bounds controls exercise unavailable
  storage, invalid live/head extents and unsupported height.
- Wrong ring signer offset, wrong tree value stride and early success each
  compile but fail the tests (exit 101). An early match followed by unavailable
  subtree storage demonstrates that a hit does not bypass subsequent reads.
  This last check is a local view contract, not native malformed-memory behavior.

## Limits and remaining gaps

This is a safe native-view implementation, not native ABI or object-code
identity. Stable storage, valid sorted outer maps and valid linked trees are
premises. The method does not validate global key order or parent/child
consistency. Local Bounds errors, a height cap of 64, and checked extents are
host API policy; no equivalent target error handling is claimed. The method
may read a different subset/order of metadata around the final element.
No allocation failure, panic runtime, full exception/unwind, or whole-ELF claim.

The compiler grounding still retains the prior opaque diagnostic contract and
extra tree wrapper. Its two-CGU caller is 822 versus 838 bytes; inlining the
wrapper produced 1088/1120-byte exploratory callers, not a match. Those failed
candidates remain under work/. They are not counted as identity. Full caller
composition without those contracts remains the next compiler question.
No additional registered-byte coverage or acceptance gate is requested.
