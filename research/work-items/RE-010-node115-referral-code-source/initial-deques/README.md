# RE-010 #3924 · First referral allocation through repeated growth

Action-dispatch, Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2843bd1724309b0ab993db51e0b5543e388f94fe returned NeedsGrowthOrTree
on the first probe input (before.log, PID removed, original register
call without buffer arguments). src/node115-referral-code/index/insert.rs
adds register_with_buffers to supply the two allocation results. Existing
register still declines initial allocations without fresh IDs.

## Evidence

offline.log covers the complete readelf FDE at ELF VA
[0x43bd550,0x43bd639). See full-deque/offline.log for both calls
at 0x43bc245 and 0x43bc405 and the stores on success. With old capacity
RSI zero, 0x43bd59a skips reallocation. R14 is RCX times R9, giving
416 and 192 bytes for four slots. Alignment R15 is eight and satisfies
both predicates at 0x43bd5d8..0x43bd5e7. The call via 0x64df480
resolves to 0x6355830. Nonzero RAX goes into result +8 and the
discriminant is zero. Thus no prior buffer is needed. With both heads
zero the growth moves are skipped. The prefix tie on insertion places
the first record at slot three (deque-registration/offline.log).

## Reproduce from repository root

Python 3.12.3, readelf, Capstone and rustc versions in offline.log.
Sibling volume-deque helper uses rustc --edition=2021 -O. Existing lockfile.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
for k in initial-deques full-deque deque-registration; do
  python3 $r/$k/replay.py | sed 's/ *$//' | diff - $r/$k/offline.log
  sha256sum -c $r/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

192/192 paired snapshots matched sorted flat lists overlaid on physical
storage with both headers and both copies checked. Three 64-write runs
start with both rings empty and unallocated or one preallocated on
either side. Address and code ranks vary independently. Each 65th
insertion reaches unsupported conversion unchanged. Five invalid ID
pairs and insufficient volume left state unchanged. All 21 instruction
mutations detected. Both prior replays unchanged before refreshing
the live digest. 15 tests passed in tests.log.

IDs are opaque, with distinct new storage supplied by the caller.
The shared dangling value eight is synthetic. Snapshot errors and
zero-filled slack are model conventions. No captured execution,
allocation failure model, allocator body closure, compiled identity,
masks, placement or gate claimed. Next trace the 64-row conversion
before code collision rejection in the address entry helper.
