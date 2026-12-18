# RE-006 #3915: TWAP result cleanup dispatcher

Component: orderbook. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f09890` on `codex/verified-round8-22`. Independently authored MIT Rust.

## Increment and selection

The earlier result reducer left its cleanup callee external. This adds the
complete logical dispatch at `[0x5a4a6f0,0x5a4aa3a)` to the existing orderbook
crate as `twap_result_cleanup`. It implements payload selection, nested calls,
release sizes/order, and both owned-allocation unwind guards. The runtime trait
supplies native-layout reads, nested destructors and deallocation; it never
dereferences or frees a native address itself. It is usable with a caller-owned
runtime, but is not connected to the engine's unrelated logical fill objects.

Checked `git log --all`, the preserved secondary-take commit `9ede610a9`, both
previous rebuild packets, component ownership and empty seed catalogue. The
higher-address direct callees in secondary-take already have registered
comparisons (including conversion, deque wrap-copy and binary search). The
highest remaining non-PLT direct callee in the earlier result-reducer packet
is this dispatcher. No registered window or Rust implementation was found for
it. The earlier packets are unchanged; neither pending secondary-take files
nor shared/alt-chain code are edited. The scope is dispatcher implementation,
not a lookup-table-only claim or a rediscovery of the known call edge.

## Original evidence

All addresses are linked ELF virtual addresses; upper bounds are exclusive.
`static.json` binds the input digest, actual .eh_frame FDE (842 bytes), all four
relative jump tables, caller, and every call/tail-transfer/indirect jump.
`body.txt` retains all 235 decoded instructions with their original bytes.
Replay checks complete decoding, direct branch destinations, table destinations
and the unchanged original disassembly. This is static inspection only.

* The direct edge at `0x5a12944` belongs to the earlier result reducer FDE
  `[0x5a124d0,0x5a12b49)`. Its `call` reaches the selected cleanup body.
* Outer tag is a u16 at +0. Tables at `0x938fb4` and `0x939224` cover 61..216
  and 240..265. Explicit high tags include 352, 367, 381 and 392. Most tags
  return without reading a payload. `routes.txt` is the compact native route
  oracle; replay checks it against the captured tables and high-tag branches.
* Tags 61/200/392 release only positive signed size at +8; ordinary buffer
  variants release any nonzero size. Tag 193 decodes the high-bit niche:
  index zero calls `0x5a4b8f0` at +24, indices 1..3 do nothing, other indices
  use the buffer path. Tag 192 dispatches a byte tag through `0x93931c`.
* Tag 194 owns a 40-byte allocation. Inner tag zero releases its nonempty
  buffer before the box; tag one calls the nested destructor at box+8 before
  the box. The landing pad at `0x5a4aa1f` releases that same box on unwind.
* Tag 261 releases +8/+16 then +32/+40 with the second size multiplied by 16.
  Tag 352 dispatches another byte through `0x93928c`, with nested variants,
  independent optional allocations, and dynamic destructors. Subtag 3's
  word at +32 maps values below 38 and value 49 to `0x5a543f0`, 38..48 and
  50 to no cleanup, and larger words to dynamic ownership.
* Dynamic destruction invokes vtable+0 when nonnull, then loads size/alignment
  from vtable+8/+16. Zero size suppresses release. Alignment flags are
  `trailing_zeros(alignment)` iff alignment exceeds size or is at least 17,
  otherwise zero. The unwind landing pad performs the same release. Reads
  occur after the destructor on both paths; tests include callback mutation.
* Allocator slot `0x64df4a0` is R_X86_64_RELATIVE to `0x635de30`. Direct nested
  helpers `0x5a4b8f0` and `0x5a543f0`, dynamic vtable calls and `_Unwind_Resume`
  at `0x63f0a50` remain external. No masking or relocation closure is claimed.

Native business variant names are intentionally not inferred. Opaque addresses,
record offsets and callback effects are observed; the `Runtime` API is a safe
model of those boundaries, not an assertion of the native Rust enum's type.

## Reproduce and validation

From the repository root, without arguments:

```sh
python3 research/work-items/RE-006-i3915-orderbook-rebuild-result-cleanup/replay.py
```

Replay writes only under ignored `work/`, authenticates original evidence,
runs the four new Rust tests in debug and release, runs the existing reducer
and live-take regressions, compiles eight source mutations against unchanged
tests, checks rustfmt and `git diff --check`. Cargo is offline/locked with at
most two build jobs. It resolves paths relative to its own location, so neither
the original checkout path nor preexisting build products are required.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Linux x86-64.
No new dependency or Cargo manifest/lockfile change.

`checks.log` is the original offline replay output; `controls.json` records
baseline success and eight expected test failures. The source controls change
signed-size handling, niche routing, box size, vector scaling, nested threshold,
optional sentinel, alignment cutoff and dynamic destruction. Six decoded-byte
controls independently check instruction-integrity sensitivity; these are not
semantic execution tests. Rust coverage includes all 65,536 outer tags using
the extracted native destinations, all 256 values of both byte subtags,
zero/high-bit/nonzero capacities, sequential releases, no record mutation,
null/non-null destructors, size/alignment boundaries and normal/unwind paths.
Only authored Rust runs; no captured instructions are executed or emulated.

`make doctor verify` passed initially; `make verify` passed with the new source.
The resumed validation logs remain under `work/worker22-doctor-verify.log`
and `work/worker22-final-replay.log`. Full suite and catalogue checks are
coordinator-owned. No inventory/literal interpretation or generated data was
changed, so `make reproduce` is not required. The resumed debug/release tests and final replay passed. An overlapping
replay invocation failed in its source-control subprocess; both invocations
shared the same scratch paths. The final replay completed successfully, and
the source controls were rerun serially. This failed invocation is retained
in `work/worker22-replay.log`; intentional mutation failures remain controls.
The initial fetch was slow; a concurrent bounded retry timed out (124), while
the original fetch succeeded and created the required clean branch. On resume,
this uncommitted implementation was retained on its existing branch. The latest observed upstream tip
`2bc7d09cf` has no changes to these implementation/test paths or this packet;
the secondary-take work is already upstream and is not duplicated here.

## Limits

No gate change. This is a complete **logical dispatcher**, not a native ABI
implementation or whole-component equivalence proof. Runtime reads must model
valid live layouts, the caller must consume each owned payload once, and
allocator callbacks must return without unwinding. Pointer overflow, invalid
objects/vtables and double cleanup are outside that contract. Rust panic
unwinding supplies the tested two guards; foreign exception ABI/personality
metadata is unmeasured. No compiler-produced raw/normalized identity comparison
was made, and no masks or byte-match credit are requested. The helper bodies,
allocator, vtable/data identities and integration into the engine remain open.
Next recover `0x5a543f0` and its data ownership to close one nested drop edge.

Resume fetch limitation: additional `git fetch origin main` attempts returned
`fatal: Unable to create .../.git/shallow.lock: File exists.` The lock was left
untouched. The last observed origin/main tip was inspected, but freshness beyond
that tip could not be established at commit time. The existing branch was kept;
no merge, rebase, reset or push was performed.
