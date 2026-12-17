# RE-012 #3927: peer queue cancellation dispatcher

Component: node-runtime; independent MIT Rust in
`src/node115-peer-queue/cancel.rs`, exported by the existing crate.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.

## Bounded question and prior work

The earlier `RE-012-node115-peer-response-queue/queue-timeout-drop` packet
explicitly left the inner dispatcher at 0x2ca4090 open. The sibling
`greeting-arbitration`, `receive-drop`, and `pending-connect` packets establish
individual arms, not this dispatcher's complete local exceptional control flow.
No entry for 0x2ca4090 was found in the base byte-window registry. The component
catalogue assigns this crate to node-runtime; the seed catalogue has no
node-runtime-labelled entry. No imported source or prior evidence was edited.

This increment recovers the dispatcher as an offline Rust effect projection,
including local unwind cleanup and double-unwind termination. It does not
replace existing typed send/receive operations or operate on native resources.

## Observations

The FDE is [0x2ca4090,0x2ca427d): 493 bytes, 110 decoded instructions. ELF VAs
are used throughout; code offsets here are VA minus 4096. The jump table at
VA 0x60b9c0 uses identity file offsets and signed 32-bit relative entries.
`results.json` records its entries, FDE/LSDA, helper FDE hashes, relocated GOT
identities, and the actual call at 0x2c870bb from the outer cleanup.
`instructions.txt` preserves this bounded body with original bytes.

* Byte +0x17e selects tags 3, 4, 5, 6; all other byte values return untouched.
  Tag 3 tail-calls 0x2caaf60 with +0x188 and has no local cleanup continuation.
* Tag 4 tests +0x4d8 == 3. Its active arm calls 0x2ca5820 at +0x1b0,
  frees the buffer only if capacity +0x198 is nonzero, then joins stream cleanup.
  The saved pointer is +0x1a0. Inactive send still reaches stream cleanup.
* Tag 5 tests +0x401 == 3, then +0x200 == 3 (header) or 5 (body).
  Header calls 0x2c92940 at +0x208. Body calls 0x2c91ef0 at +0x240,
  conditionally frees capacity/pointer +0x218/+0x220 and clears +0x201.
  Other nested tags bypass these operations but still release the stream.
* Both arms call 0x2c9d280 at +0xd8 and clear +0x17c after normal return.
  LSDA maps header/send/body unwinds to 0x2ca4234/0x2ca4239/0x2ca420d.
  Buffer release and body-flag clearing survive an inner unwind. Stream cleanup
  then runs. A stream-only unwind clears +0x17c at 0x2ca426e before resumption.
  A second unwind during that cleanup reaches 0x2ca4265 (termination), before
  clearing +0x17c. This distinction is exercised by two-fault controls.
* Tag 6 requires both +0x218 and +0x210 equal 3. It decrements the referenced
  counter and dispatches the final release only on zero, choosing one of the
  two relocated helpers by byte +0x1a0 == 0. Timer cleanup at +0x1b0 follows,
  including on a final-release unwind. A second timer unwind terminates.

Names such as stream, timer, body and send inherit the prior bounded call-site
attribution; exact original Rust names/types remain inference. Exception table
call-site records and landing instructions are observations, not inferred from
Rust source. Helpers remain opaque contracts: identity is not equivalence.

## Independent implementation and verification

`State::cancel` independently expresses these effects using named logical fields.
`Err(u64)` supplied by a helper models its unwind token, not a native recoverable
Result ABI. The returned `Failure::Abort` records termination without aborting the
analysis process. Free is explicitly assumed non-unwinding; violating this
contract panics. This is not an allocator or socket implementation. Inactive
union storage is ignored; counter zero/wrap and nonboolean tags are predicate
controls, not claims that native valid objects reach those values.

`check.py` interprets the complete selected instruction body and its decoded
LSDA with an independent byte-addressed memory model, external helper stubs,
original jump table and relocated call destinations. It never executes captured
instructions. It compiles only the independently authored Rust probe at opt-level
0 and 3 with rustc 1.95.0. The input matrix covers all 256 outer tags plus
suspension/nested-tag boundaries, both driver variants, reference counts
0/1/2/u64::MAX, capacities 0/1/4096, and normal/single/double unwind cases.
It compares full effect sequences, retained reference count, both ownership
bytes and the original unwind token/termination outcome.

All 40,576 cases agree per profile, covering all 110 instructions and 28
conditional edges. Nine instruction mutations change observed results; removing
the body-unwind landing pad also changes results. Raw result digests, witness
inputs and tool versions are retained. The compiler projection has a different
logical ABI: **no machine-byte equality, relocation placement, whole-function
identity or new covered-byte claim** is made.

## Reproduce

From the repository root on Linux x86-64 with offline pinned tools:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-cancel-dispatch/check.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml
```

The checker writes transient binaries and results under
`work/re012-worker12/cancel/`, and compares its records with the committed files.
The compiled probe uses the actual crate module directly without copying or
modifying its source. No captured node, networking, keys or live descriptor
operations are used. At most one rustc invocation runs at once.

`make doctor verify` passed: authentic inputs/imports and 9,654 prior packet
manifests verified. The existing crate test run passed 33 tests, zero failures.
The focused replay passed after formatting. Full suite/catalogue are delegated
to the coordinator by assignment. No inventory/literal interpretation changed;
`make reproduce` was not required. Compact exact check receipts are in
`verification.txt`; verbose logs remain under ignored `work/re012-worker12/`.

The initial authorized `git pull --ff-only origin main` ended with exit 1,
`fatal: fetch-pack: invalid index-pack output` (reported when interrupted after
its prolonged wait). The later `timeout 45 git fetch origin main` exited 124 with no Git
diagnostic. Thus base identity is recorded, but freshness against remote main
could not be established. No pushes, rebases or shared registry changes.

## Remaining gaps

This is a bounded implementation/proof increment, not full node-runtime recovery.
No gate changes. It excludes helper internals, allocation behavior, actual Rust
unwind ABI integration, captured layouts as usable Rust structs, and concurrent
resource ownership. The next question is composing this dispatcher with the
existing typed pending send/read states while preserving their ownership and
cancellation invariants, then comparing compiler-produced code at the native ABI.
