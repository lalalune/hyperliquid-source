# RE-006 · #3915 · Spot cancellation across the level unlink

Component `orderbook`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `73eb63e2fdfedda0ee6f19f0279163ceaad502af`. Worker B, step 2.
New source is MIT. Coordinates are ELF virtual addresses with exclusive ends.

**Which values survive unlink, and what happens if the user's active set lacks
the slot?** Both spot callers keep the earlier code word for the counter.
Release uses the returned side, price and remaining quantity. A set miss skips
the counter and still releases. [level.rs](level.rs) reconstructs the two
callers with typed helper boundaries. The two complete Rust symbols reproduce
the tested paths. Both extents remain unmatched.

## Scope and overlap

The [lifecycle model](../RE-006-node115-orderbook-p03-lifecycle/book.rs)
left these callers as placeholders. The [previous pair](../RE-006-node115-i3915-pair-b/)
compared lifecycle unwind data, and [pair A](../RE-006-node115-i3915-pair-a/)
addressed HIP-3 admission. The spot modify replays exclude linked payloads.
[Release dispatch](../RE-006-i3915-orderbook-ownership-release-dispatch/)
traced the release registers. [Removal counters](../RE-006-i3915-remove-counters/)
studied their callees. The new evidence joins actual set and waiting removals
to both spot callers and changes transferred fields one at a time to distinguish
pre-unlink reads from post-unlink reads.

An intervening [perpetual pair](../RE-006-i3915-levelperp/) covers different
starts, 0x58e2a80 and 0x58e36c0. Its pre-unlink side and original-size rule
would give wrong results here. No previous helper or perpetual extent is
counted. Seed catalogue empty. The live registry at
`3cab3f6b0b581eb53346f1fe2ff765db2f68aea0` had 1,053 shards and
131,336 rows including the root, with no intersection with these callers.
No external queries or submissions. The coordinator owns `make doctor` and
`make verify test catalogue-check`. No inventory or literal analysis changed.

## Reproduce

From the repository root on Linux x86-64 with the installed tool versions
in [validation.log](validation.log), run offline.

```sh
set -eu
d=research/work-items/RE-006-node115-i3915-step2-b
w=work/i3915-step2-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p "$w"
python3 -B "$d/verify.py" > "$w/replay.log"
diff -u "$d/validation.log" "$w/replay.log"
```

[verify.py](verify.py) loads the five [pinned inputs](inputs.sha256)
from the checkout or their original local Git blobs, independent of HEAD and
later registrations. The Rust module imports the earlier user, links, slab,
map and allocator definitions. Two fresh serial staticlib builds use one CPU,
rustc 1.95.0, edition 2021, opt-level 3, checked overflow, PIE, three codegen
units, ThinLTO and save-temps. Only the standard library is needed. There is
no Cargo graph or native link. Neither the capture nor an archive runs on the
host. [paths.py](paths.py) interprets the target and placed Rust instructions
separately using the pinned `tools/x86_115.py` and synthetic memory.

## Evidence

Change types: non-ui

Test results: Two builds agree on both STT_FUNC bodies and relocation lists.
Each pair agrees on 152 fixtures, comprising 144 successes, three false
returns, four allocator-error stops and a negative-price unwrap stop.
The main fixtures reached 499 of 556 decoded target instructions and 553
of 602 Rust instructions per copy. Each copy also passed six returned-field
probes and a changed pre-unlink code check against a common baseline.

Proof of change: [records.json](records.json) retains complete target bytes,
FDEs, references, xrefs, dynamic slots, helper bounds and hashes, Rust
relocations, placed bytes, control outcomes and shared observations. Fixture
rows give arguments in `Replay.fixture` order, target and Rust step counts
and the equal result. The result includes helper order, vector length at
the selected calls, state words and defined event fields.

Runtime logs: [validation.log](validation.log) records the commands, tool
versions, digest and actual static replay. An initial verifier assumed both
panic Locations had the same anonymous section number. The two numbers
differ. The verifier now reads the referenced data and distinguishes the
three PC32 roles by section contents and size.

| Rust symbol | Node FDE extent | Incoming cancel call | FDE record | Counter | Rate offset |
|---|---|---|---|---|---|
| large | 0x58e1400..0x58e1f34 | 0x58e0f4c | 0x138985c | 0x5913b20 | +0x15c8 |
| small | 0x58e1f40..0x58e2a74 | 0x58e0aec | 0x13898b0 | 0x5913430 | +0xa58 |

### Observations

Offsets below are relative to either start. Both incoming calls decode from
their own FDE starts. The level diagnostic points to `l1/src/book/level.rs`
line 32, column 54.

* +0xe8 takes an ID from user state +0x20. Tag 3 selects the slab path.
  On a hit, tags 0 and 1 use terms at the base and tag 2 uses +8.
  The waiting path clones the optional vector inline. The slab path calls
  0x5b45a00 at +0x782. Each clone allocates 32 times length, while cleanup
  frees 32 times the old capacity. The empty vector has pointer 8.
  Absent and empty remain distinct. Changing the old storage after release
  leaves the published rows intact in interpreter memory.
* Each cancellation appends a 712-byte event with tag 3, high-bit marker at
  +8, 168-byte row at +16, optional data at +184, clock at +240, user at
  +252 and reason at +272. A waiting hit publishes before client-ID removal
  and the unconditional counter call at +0x53c. Release quantity is zero.
  On a resting hit the client-ID call precedes slab validation. Unlink
  publishes a removal diff before the cancellation event. At simulated
  allocation failure only the earlier diff survives on the slab path.
* The resting path saves slot +0x68 before unlink at +0x68c. After both
  publications, +0x931 removes index 1 from the user set at +0x40. With
  keys [0,1] the leaf and set lengths both fall to one and +0x969 calls
  the counter. With [0] the length stays one and +0x938 skips the call.
  Both enter release at +0x9da via slot 0x64e5a50 to 0x3c0daf0.
* Changing +0x68 from 10 to 266 before unlink yields 266 at the counter.
  Changing only the returned +0x68 leaves 10. Returned +0xd2, +0xb0
  and +0xe0 individually change the release side, price and quantity.
  Returned +0xe8 has no effect. Returned +0x90 changes the event's word
  at +0xd0. These are synthetic data-flow tests only.
* Inverting the branch after set removal independently in target and Rust
  reverses the counter decision for hits and misses, detected in 8/8 runs.
  Redirecting the target load at +0x8cf from remaining to original returns
  a release argument of 47 instead of 37 in both copies. All corruptions are interpreter-local.

## Comparison and limits

[unplaced.bin](unplaced.bin) holds the two complete compiler symbols in
table order. Each has 34 PLT32, 19 GOTPCREL and three PC32 fields.
Each signed four-byte displacement is computed as `destination − 4 − field VA`. The verifier decodes every placed reference, checks zero
placeholders, shifts each field, omits the final record and tests an
incorrect addend. Placement uses observed target addresses in separate
address spaces. Rust calls growth directly where the target uses a GOT
slot. Two source-only cleanup roles use synthetic destinations 0x7000100
and 0x7000200. The panic data placements identify roles only. Original
source coordinates, vtable identity, exception paths and linkage remain open.

Each Rust body is 3,175 bytes against 2,868. **Two unmatched extents,
zero raw-equal, zero placement-equal.** No masks, padding, truncation or
aligned-byte totals. [candidates.json](candidates.json) supplies two
unregistered extent-mismatch rows for review. No gate or registry change.

The two sides share interpreted user entry and lookup, waiting deque
removal, level search, empty-queue refresh, slab unlink, flat level removal,
vector clone and B-tree leaf removal. Fixtures include both sides, a
wrapped ring, empty and one-key trees, missing levels, a surviving neighbor,
reserved and unreserved empty payloads, growth at both publication points,
slot bounds and a vacant slot. The user map already contains the caller.
Tree-level removal returns a fixture value. Relationship updates, ID lookup,
tracker, row builders, level destructor, counters, release, allocation,
growth and libc use contracts. The comparison excludes padding, inactive
payload bytes, helper internals outside those paths and unwind behavior.
Names, opaque layouts and caller signatures are inferred. The result is
conditional on these boundaries. Next isolate the waiting terms move and
its cleanup calls, where the Rust object expands the transfer into scalar
loads and uses separate drop glue.
