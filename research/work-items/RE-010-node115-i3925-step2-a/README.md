# RE-010 · #3925 · The action 31 call to modify_sub_account

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `847db11145576bce72a6d590773ac9ff9b2f2e98`. New work is MIT.
The investigation follows the vaults writer back one call. Its **existing
action-dispatch caller** now matches in full after placing all 17 compiler
fields. The proposed replacement adds eight raw-equal bytes, zero new
intervals and zero vaults bytes. No registry or acceptance gate was changed.

## Why this edge

[Rename exits](../RE-010-i3925-vaults-rename-exits/README.md) already
reproduced both landing pads and all 640 placed bytes at `0x366b0d0`.
The live shard still points at its 615/640 object. The validator at
`0x366b350` likewise has an existing 425-byte placement. The original
[handler](../RE-010-node115-sub-account-modify/README.md) used an opaque
writer that always succeeded. The [wave 1 placement](../RE-010-i3924-action-dispatch-relocations-wave1/)
left the writer slot and the admission lookup's panic location unresolved.
The earlier observed addresses were known. The new test predicts both with
the caller erased and replaces the opaque boundary with working Rust.

At `73eb63e2fdfedda0ee6f19f0279163ceaad502af` a local scan of the root
and 1,048 live shards (131,308 top-level rows) found one interval apiece
for the caller, writer and validator. The two shards of interest retained
the original caller and writer rows. No i3925-pair-* directory was present.
The intervening reverse-index reserve and move packets and worker B's
creation entry work deal with other paths. The #115 seed list is empty.
No online PR search or submission was performed under the offline restriction.

## Evidence

Change types: non-ui

Test results: [Offline replay](offline.log) passed on Linux x86-64. Two
separate rustc builds agreed on complete compiler text, relocations,
source digests and exception tables. The three Rust tests cover layout,
74 existing interpreted cases through the caller and a separate two-master
case. The packet's local manifest passed. An extra invocation of
`tools/verify_packets.py` ignored its packet argument and reported an
unrelated stale RE-008-i3919-order-batch-emulation-115 pin after
`20cf92482aa` changed `src/exchange/src/perp_trade_limits.rs`. The log
retains the failure and both hashes. The coordinator owns the shared
make checks.

Proof of change: [records.json](records.json) retains unplaced compiler
sections including both unequal alternatives, every field and witness,
raw difference offsets, FDE coordinates, exception tables and input hashes.
[target.tsv](target.tsv) contains the full 290-instruction disassembly.
[placed.bin](placed.bin) comes entirely from the new compiler body and
signed relocation arithmetic. [candidate.json](candidate.json) is a single
**replacement** for the same ID in `research/byte-windows/fp-action-dispatch.json`.
Its prior chain starts with the [pinned row](prior.json). Do not append it
as an additional window. Replay reads no live registry or checkout revision.

Runtime logs: [offline.log](offline.log) records the exact local command,
compiler, tests, negative controls and comparison. Only synthetic Rust tests
ran. The captured node and the separately compiled probe main never ran.

## Observations and reconstruction

All addresses are linked ELF VAs before load bias. The direct call at
`0x2bdad2f` reaches the FDE `[0x2c03970,0x2c03ec2)` at file offset
`0x2c02970`. The FDE record is at `0x1189128`. The 1,362-byte STT_FUNC
occupies its own compiler section. Every local branch lands on a decoded
instruction. The only initial masks are four bytes per actual RELA field.

| Same interval | Equal bytes | Fields left |
| --- | ---: | ---: |
| New typed object | 1,296 / 1,362 | 17 |
| Outside compiler fields | 1,294 / 1,294 | 17 |
| Prior registered candidate | 1,354 / 1,362 | 2 |
| New placement | 1,362 / 1,362 | 0 |

The [scratch projection](projection.diff) gives the existing wrapper a
72-byte IndexMap at exchange +0x3c58, a borrowed optional String to copy
and an owned action with child at +24. It keeps the adjacent index at
+0x3ca0. [writer.rs](writer.rs) searches the sender's rows, checks
length and lowercase collisions before membership for present names,
and moves the owned name only into the first matching row. Missing
membership returns both 20-byte identities. The caller copies the original
sender at `0x2c03c4f`, sets the state pointer at `0x2c03dc5` and passes
the result buffer, state, sender and action in RDI, RSI, RDX and RCX.
The success test at `0x2c03e0d` maps 0x1a2 to outer tag 14. Failure carries
the inner result at +16 with outer tag 15.

The Rust test reuses `src/vaults/tests/rename_115.tsv` from
[rename ownership](../RE-001-i3925-subaccount-rename-ownership/), restoring
its distinct-master fixture. It checks error identities, the entire row
state and a successful clone's distinct allocation and exact capacity.
It covers absent and empty names, 16/17 and 100/101 bytes, duplicates,
first-match order and all 20 single-byte child differences. A second
fixture uses a distinct effective user. Changing the Rust caller to write
under that user yields 0xe6 instead of 0x1a2 and fails the test.

## Placement and controls

The verifier hashes the capture, saves the comparison slice and zeroes
the whole caller before constructing the prediction image. It derives
FDE ranges from `.eh_frame`. Each compiler field receives destination
plus addend (−4) minus field VA. No masks remain in the result.

* Fifteen fields use identical compiler symbols and relocation types
  in three disjoint sibling methods from the same build. Their complete
  masked bodies locate `0x2c11290`, `0x2c03ed0` and `0x2c1df30`.
  Every available witness must agree. For PC32 +1299, the three LEAs
  at `0x2c1166e`, `0x2c0431b` and `0x2c1e3f8` all select
  `0x6493b30` among five copies of the vendored map.rs 762:26
  Location. The public indexmap 2.5.0 object references 697:26.
  The data itself differs. Only its placement is claimed.
* GOTPCREL +1175 belongs to the call at `0x2c03e05`. The independently
  rebuilt rename object, with seven compiler fields excluded, finds
  exactly one 640-byte FDE. Its unique RELATIVE GOT slot is
  `0x64e6a58` pointing to `0x366b0d0`. The earlier caller observation
  in rename-exits supplies no displacement to this prediction.
* The typed caller changes the failure symbol at +1328 even though its
  unplaced text equals the old Vec probe. The original record named
  `alloc::alloc::handle_alloc_error` while reporting the destination of
  `RawVec`'s failure handler. The [reserve-growth](../RE-001-node115-reserve-growth/)
  sections distinguish the 19-byte helper at `0x141e251` (slot
  `0x64df490`) from the 21-byte `alloc::raw_vec::handle_error`
  at `0x141e264` (slot `0x64df498`). The latter matches both the new
  symbol and target call at `0x2c03e9e`. This field was already placed
  in wave 1 and earns no further credit.
* The 40-byte caller LSDA at `0x26c980` agrees with the typed object.
  Its range `[0x2c03c0b,0x2c03ea7)` has no local pad. The writer's
  lookup and validation calls land at `0x366b329` and `0x366b324`
  respectively. This supports cleanup in the writer on these paths.
  No unwind or helper interval is newly credited.
* Each single low-bit text flip fails full comparison. So do four
  extent/shift controls and 23 redirects that survive masking, including
  the four other Locations, neighboring slots and the other allocation
  helper. Direct String clone (1,426 bytes) and conversion via `Box<str>`
  (1,456 bytes) introduced out-of-line operations. Neither was truncated.

## Reproduce

From the repository root with Linux x86-64, rustc and Cargo 1.95.0
(LLVM 22.1.2), Python 3.14.10, Capstone 5.0.7, pyelftools 0.33,
GNU patch 2.8.1 and the locked dependency cache available offline, run

```sh
p=research/work-items/RE-010-node115-i3925-step2-a
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[rebuild.py](rebuild.py) uses the existing
[locked harness](../RE-010-node115-action-dispatch-logic-byte-matches/harness/),
including indexmap 2.5.0 and tikv-jemallocator 0.6.0. It patches only fresh
temporary copies of account-wrappers plus validator-dispatch and sub-account-modify.
One locked Cargo release dependency build is shared. Rustc compiles the
boundary separately and emits caller objects with edition 2021, -O,
overflow checks, 16 codegen units and ThinLTO. Each invocation runs
serially under `work/i3925-step2-a`. The Rust test filter excludes the
unrelated inherited hash test. Use `--record` only to regenerate outputs.

## Limits

The candidate covers the caller only. The new writer is a behavioral
projection and its own code was not scored. The alias override and common
checks remain probe boundaries. Precise original types, allocator behavior,
vendored data, transitive unwind behavior, integrated dispatch and full
node identity remain open. The next comparison could replace the alias
override boundary and test whether the same admission code still emits
the observed original-sender copy. No full-scope gate is requested.
