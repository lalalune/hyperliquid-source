# RE-001 #3929 · L1 entry points, decoder callers and data references

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot and source base `7b56eb22394aebca03c9651c4c6216119fa96d0e`.
All addresses are ELF VAs with exclusive ends. Static analysis only.

## Proposed working counts

The first column is a provisional first-party function-window count under the allocation
rule below. **None is a full-scope denominator.** All eight identities stay open.
The raw, relocation-only, unequal-extent and open columns partition the proposed count
using the pinned catalogue before the new experiments. Open means no registered
full-FDE comparison at this revision. The last two columns count additional unknown
targets outside the proposal. They overlap across components.

| Component | Proposed | Raw | Reloc only | Unequal | Open | Shapes | Via branch | Extra via pointers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| action-wire | 3140 | 564 | 2556 | 0 | 20 | 1280 | 1406 | 10 |
| action-dispatch | 684 | 48 | 500 | 0 | 136 | 453 | 2926 | 155 |
| exchange | 439 | 212 | 219 | 0 | 8 | 193 | 1319 | 42 |
| orderbook | 618 | 226 | 387 | 0 | 5 | 237 | 1021 | 60 |
| risk | 665 | 363 | 289 | 5 | 8 | 305 | 464 | 7 |
| assets | 477 | 111 | 360 | 0 | 6 | 251 | 276 | 13 |
| fees | 245 | 80 | 163 | 0 | 2 | 145 | 257 | 9 |
| vaults | 226 | 126 | 99 | 0 | 1 | 100 | 43 | 4 |

6,494 disjoint extents include 6,308 catalogue candidates and 186 additional
members. The experiments below cover two of those 186. They give one additional
relocation-qualified comparison for fees and one unequal-code result for orderbook.
5,364 distinct open references remain outside the allocation including possible
table tails. `summary.json` lists terminal owners, remaining mapped candidates,
PLT exits, shared counts and sensitivity to those tails. Do not add these to the
proposed counts. For example, six components reach the lazy initializer
`0x3714110` via slot `0x64fb8b0`. A vaults path goes from `0x44a9430` to
`0x369a210` to this slot. The independently matched [constructor](../RE-001-node115-vault-weight-update/third-default/README.md)
is left shared here.

## Evidence and inference

[Members](members.tsv) lists each distinct extent once. Filter on allocation and
`component=root` in paths for the proposed members. The other rows preserve
reachable helpers, callers, source locations, mapped exclusions and associated
decoder strings. Hexadecimal addresses inside fields omit the prefix.

* Decode all 135,313 non-overlapping .text FDEs with the [ownership reader](../RE-001-node115-fde-component-ownership/ownership.py).
  Fail on incomplete instruction decoding or changed registered body hashes.
  Include complete first-party target extents even when source length differs.
  Keep the dependency tag as the terminal owner. Allocation and comparison flags
  inherit the catalogue's uncertainties, including placed operands and source reuse.
* Join the eight sibling `*-mapped-inventory/inventory.tsv` files by both endpoints.
  Preserve the prior categories. Add 136 unmapped-by-registry three-router entries
  (including handlers reached through switch tables), three literal cases below,
  and 47 single-map cases with a source citation, closure or owned location plus
  an edge to or from the same component's anchors. Reject conflicting first-party
  Locations. For multiple anchor components require a corroborating Location.
  The anchor_xref column records a witness. Component names on Location slots use
  research/components.json. Inlining, prior misallocations and generic wrappers
  can still mislead. Adjacency, a type name alone and exclusive reachability alone
  give no membership.
* Trace references to a fixed point through unknown starts, stopping at other
  allocations and registered dependencies. B is direct call/jump or a resolved
  GOT branch, A an address taken, P a referenced relative pointer slot, V a
  possible Rust vtable drop or first method, T contiguous later pointers that
  may belong to another object. V/T give base+offset. Header checks include
  aligned size, power-of-two alignment and a relocated first method. These are
  possible uses. They do not prove dynamic selection. Paths give D for reachable
  via branches alone, F for additional pointer reach, T for table-tail-only
  reach, then shortest depth, predecessor and edge in the expanded graph.
  Referrer is one incoming witness. Data slots omit GOT. Locations and serde
  decoder strings include the relocated record address. Unknown non-start exits
  from the primary walks all land in .plt.
* The [shape classifier](../RE-001-node115-residual-twin-classes/classes.py)
  groups proposed bodies by bytes after zeroing RIP disp32 and direct branch
  rel32 fields. Shape VA is the first proposed representative across this lane.
  There are 2,845 distinct shapes. A separate instantiation at a separate VA
  requires its own comparison. Shape equality grants no byte or callee credit.

## Implementation and comparison

[Raw output](comparison.json) preserves compiler and target hex, actual object
relocations, differences and call sites. No operand placement.

* **Fees** `0x36a5440..0x36a54a0` was bracket-only in the mapped set. Five
  direct calls from four FDEs include VipFees and FeeSchedule. The wrapper
  passes the 15-byte name FeeRateMapSerde at `0x79d4bf` to `0x2f58790`.
  Two fresh builds of the [existing Rust harness](../RE-008-alt-exchange-book-records/harness/l/src/exch.rs)
  agree on both functions and their relocation records. The wrapper matches
  88/96 raw, 88/88 outside PC32 +11 and PLT32 +26 (four bytes each, addend -4).
  Both destinations are checked against the actual literal and callee symbols.
  The vendored decoder at `0x2f58790..0x2f5966e` matches 3,630/3,806 raw and
  all 3,618 unmasked bytes. Its own 47 downstream relocations remain unbound.
  Shortening the wrapper or dropping PLT32 fails. Flipping one bit at each of
  the 96 offsets exposes exactly the eight masked bytes.
* **Fees** `0x31d8560..0x31d99bc` references the string record `0x6462940`
  naming FeeTrial with three elements and calls the wrapper at `0x31d904b`.
  Caller `0x30673b0` has two such calls but lacks that attribution and stays open.
* **Orderbook** `0x5101b80` references header `0x64a1bd8`. Its first method
  slot `0x64a1bf0` leads to Option formatting at `0x51002f0`, with calls at
  `0x5100388` and `0x51003f9` to `0x51ad190..0x51ad1bf`. The length and
  relocated pointer tables at `0x91fe90` and `0x64a3f00` spell Alo, Ioc, Gtc,
  FrontendMarket and LiquidationMarket in matching-engine tag order.
  The [Debug candidate](tif.rs) gives 47 bytes but only 22 raw equal.
  It uses a relative i32 table instead of the observed absolute pointer array.
  The source PC32 offsets 9 and 20 differ from the target fields 12 and 23.
  No masking. The final indirect write through slot +24 remains unresolved.

## Reproduce

Run at repository root with local Git history containing the snapshot. Linux
x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU ar and rustc
1.95.0 (59807616e). The shell script uses the existing locked, vendored Cargo
workspace, release ThinLTO, overflow checks, four jobs and two fresh work/
directories. It compiles the TIF probe separately. No executable is run.

```sh
p=research/work-items/RE-001-node115-l1-ownership
python3 "$p/inventory.py"
bash "$p/rebuild.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_identity_readiness_115.py
make verify catalogue-check
make reproduce
```

## Registry reconciliation

At b05d9547d5e3fda814a9893754d54ebad61bf0b2 the catalogue already
contains both 0x36a5440 (node115-harness-rematch-01-36a5440, exchange)
and 0x51ad190 (node115-dcopy-51ad190, serialization). A registration
attempt conflicted with those extents. Both existing rows are preserved.
The independent compiled excerpts in wrapper.bin and tif/wrapper.bin are
packet evidence only. The two proposals here use caller and literal evidence
for fees and orderbook and disagree with those catalogue allocations.
Count each address once. The [expanded inventory](expanded/README.md)
and [action callbacks](arguments/README.md) use dated snapshots. Do not
sum these tables or treat them as the current registry. No gate change.

Unwind coverage does not establish
every function, landing pad, or non-FDE entry. Indirect calls without identifiable
slots, whole-ELF identity and the remaining mapped conflicts are open. Next trace
`0x30673b0` through `0x329f6a0` and `0x451a350` to distinguish a separate
fee record from shared map decoding.

## Risk window at 0x38b4f80

On bb18b2a301 the catalogue stopped at a changed evidence digest for
[the reverse tier search](../RE-007-i3916-risk-tier-by-leverage/README.md).
The old index pin matches records-before-integration.json. The new record
differs only in the Rust symbol hash. The replay below verified the
895-byte body at 0x38b4f80..0x38b52ff, including 879 non-relocation
bytes, four reference bindings and unwind instructions. This remains one
risk member. Refreshing the records.json digest with byte_windows_io
preserves all shard rows and both results. No new credit.

```sh
q=research/work-items/RE-007-i3916-risk-tier-by-leverage
python3 "$q/verify.py"
sha256sum -c "$q/MANIFEST.sha256"
diff -u "$q/records-before-integration.json" "$q/records.json" # symbol only
make verify catalogue-check
```
