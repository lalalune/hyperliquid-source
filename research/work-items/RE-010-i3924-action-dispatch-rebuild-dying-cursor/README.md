# RE-010 #3924: destructive display-name tree cursor

- Component: action-dispatch; worker 18; static Linux x86-64 node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference: coordinator snapshot `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
- Claim: independent Rust recovery of the complete normal-return cursor operation,
  with external release/failure edges and an **unmatched** compiler comparison.
  No gate or whole-handler identity claim.

## Gap and ownership

The previous worker increment `5b6394c1def24c6c13650d5de97f0c8e38286fb4`
identified this upsert dependency but did not reconstruct it. That commit and
its original upsert evidence remain unchanged in Git; neither the upsert module
nor its packet is present in the supplied coordinator snapshot. This packet
requires neither. Current main has the borrowing tree cursor, core ownership,
wrapper and logical display-name state; this destructive cursor's node release
and exhausted-state behavior is a distinct gap. Checked component allocation,
seed catalogue (empty), byte-window registrations and relevant packet READMEs;
no registration for `0x24432e0` was found. No fetching or external lookup occurred.
Only this new packet is changed. `probe.rs` is independently authored MIT Rust,
compiled directly, without a new crate or changes to pinned existing source.

## Reproduce

From repository root with Python, Capstone, pyelftools, binutils and rustc 1.95:

```sh
make doctor verify >work/worker18/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-dying-cursor/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-dying-cursor/MANIFEST.sha256
git diff --check
```

Replay has no required arguments and only writes ignored `work/worker18/dying-cursor`.
`--record` explicitly regenerates retained results. Builds are sequential and
offline. Only authored test code executes, never the captured node, extracted
instructions or an emulator. `comparison.json` records exact tool versions,
full body hashes, caller edges, imported slots and compiler relocations.
`original.tsv` is the complete bounded 938-byte function, not a whole-node dump.

## Original observations

All addresses are ELF linked VAs. FDE `0x24432e0..0x244368a` is 938 bytes;
complete decoding and every internal branch destination are checked. Upsert FDE
`0x2dbff30..0x2dc06d2` calls it at `0x2dc0083`, `0x2dc00da`, `0x2dc038d` and
`0x2dc03ec`. This is a selected caller set, not an all-caller census.

RDI is three-word output, RSI is a 72-byte cursor. Remaining count is +64;
words +32..+56 are untouched. The front state has tag, node, height and index.
With a null node the latter words instead hold initial root pointer and height.
Nodes have parent at +0, parent index u16 at +0x1ec, key count u16 at +0x1ee,
and child pointers at +0x1f0. The output is a node/height/index handle; this
function does not itself move key/value payloads.

- Nonzero remaining is decremented first. The active tag test reads only its
  low 32 bits. The initial root is descended through first children to a leaf.
- At an exhausted node, parent and parent index are saved before releasing it;
  height increments and exhausted ancestors are likewise released. The next
  separator is returned as a handle. Advancing from an internal separator
  descends its right child to the leftmost leaf; advancing in a leaf increments
  the cursor index. This differs from the non-destructive borrowing cursor.
- Zero remaining clears the tag first and compares the **full 64-bit old tag**
  with 1. Only that value invokes cleanup. Initialized state frees the current
  node and ancestor chain; uninitialized state descends from root first.
- Node release uses size 0x1f0 at height zero and 0x250 otherwise, with flags
  zero. All four release call sites resolve slot `0x64df4a0 -> 0x635de30`.
- None writes only the output node word, leaving height/index untouched.
  Repeated exhaustion with tag zero does not read stale node memory.
- Nonzero remaining with invalid tag reaches a failure edge. Missing parent
  during active ascent releases the root first, then fails. Two panic sites
  resolve `0x64df830 -> 0x1680c10`; associated data is hashed, not interpreted.

These are instruction observations. Names and the semantic Handle/Cursor API
are inferences. The slot names `release_node` and `cursor_failure` are authored
interfaces, not recovered symbols. Failure kind numbers are test labels, not
native panic ABI. FDE/hash authentication of helpers is not helper recovery.

## Implementation and checks

`probe.rs` uses the observed physical offsets and exclusive pointers. Premises:
valid aligned, live node allocations; consistent parent/child links and count;
exclusive cursor ownership; moved-out values in previously yielded slots;
release returns normally. Native malformed memory is outside the safe contract.
The source implements all normal-return branches and exposes the two failure
edges; actual allocator, panic payload and unwinding behavior remain external.
It is not wired into the integrated node or the absent previous upsert module.

`check.rs` builds independent synthetic tree fixtures. An in-order recursive
construction gives expected handles, and postorder gives expected releases,
independently of the iterative implementation. Debug and optimized executions
check every yielded handle, remaining count and untouched back words, release
order, unique releases, exact size/flags and no release of a returned handle.
The test release callback poisons each released node before returning. Box
storage remains allocated until fixture teardown; this tests release requests
and stale-data reads, not the real allocator or physical deallocation.

There are 38 shapes and 959 handles, leaf counts 0..11, balanced heights 0..4,
and sparse chains through height 9 to cover both sides of eight-step descent.
Sparse zero-key internal chains are deliberate algorithm boundary fixtures,
not a claim that normal BTreeMap insertion produces these shapes. Exhausted
poison-pointer fixtures cover tags 0, 2, high32+1 and u64::MAX; active fixtures
exercise high32+1's accepted low32 tag. Empty and repeated exhausted calls
preserve unspecified output words. Two separate failure processes per profile
must exit 71/72. Forty-two selected instruction obligations each reject an
independent one-byte mutation with digest checks bypassed. This is not an
exhaustive instruction proof or captured-runtime differential validation.

Two fresh optimized objects match exactly. Commands use `--edition=2024
--crate-type=lib --emit=obj -C opt-level=3 -C panic=abort -C codegen-units=1`,
with repository path remapping. The full compiler STT_FUNC is **853 bytes**,
versus **938** original. No masks, byte patching, truncation, padding or aligned
percentage is used. All five actual relocations are retained: three release
references and two failure references. Original four release calls and two
panic calls are not bijectively paired with compiler calls. The release wrapper
is explicitly inline. Original compiler flags, branch scheduling, panic-data
ABI and allocator closure remain unresolved. There are no vtable accesses in
this function. Whole-ELF identity remains open.

## Results and limitations

Replay passes in debug/release, including two failure controls per profile;
42 static corruptions are rejected. `validation.txt` records final checks.
The initial comparison assertion rejected an outlined Rust release helper;
adding an explicit inline attribute removed that extra call, then all checks
were rerun. This failure is not reported as a successful comparison.

Baseline `make doctor verify` reports analysis ready but exact rebuild not ready,
then fails: `verify_packets: Packet file digest mismatch:
src/clearinghouse/src/margin_tiers.rs`. This unrelated pinned source is untouched;
repository verification is **not green**. Full suite/catalogue remains with the
coordinator. No inventory or literal interpretation changed, so reproduce is
not applicable. Former upsert evidence is preserved, not silently rebased or
rewritten. No gates changed. Next: bind yielded handles to the collection
builder's payload move and release lifecycle, and resolve compiler/call ABI
mismatches before making any identity claim.
