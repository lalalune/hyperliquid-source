# RE-004 #3908 · Event routing at 0x51fc3e0

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 0c6e1315a4. One selected relocation-qualified window. No gate change.

Can the previously [unmatched writer](../RE-004-i3908-p02b-event-writers/README.md)
be rebuilt including its clock conversion, ownership and cleanup decisions?
The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
has a 494-byte bracket here. The [replica bucket study](../RE-015-replica-bucket-presence-115/README.md)
observed the flag and fallback. This packet compares the whole callback,
including the timed and untimed routes, to compiled Rust.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-004-event-route-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51fc3e0 --stop-address=0x51fc5ce "$elf"
objdump -d -Mintel --start-address=0x56048b7 --stop-address=0x56048c8 "$elf"
readelf -rW "$elf" | grep -E '64ebc40|64e0990|64e0f70|64e0f78|64e0aa0|64df4c0|64df508|64ee178'
```

[replay.sh](replay.sh) builds the existing locked schedule-request dependencies
offline, then compiles [route.rs](route.rs) twice with the same node115-base and
vendored Chrono 0.4.38 libraries. The comparison uses ThinLTO, optimization
level 3, 16 codegen units and overflow checks. Only independent Rust tests
execute. They substitute a deterministic clock and observe the callbacks.
[offline.log](offline.log) is stdout from initial generation with
`bash "$p/replay.sh" --write`. Cargo warned about lifetimes in anyhow and a
bench cfg in Chrono. The default replay checks both builds against
[bodies.bin](bodies.bin) and [records.json](records.json).

## Evidence

All code addresses are ELF VAs. The .text file offset is VA minus 0x1000.
[check.py](check.py) validates the full FDE at 0x13313c8 for
[0x51fc3e0,0x51fc5ce), followed by two trap bytes. The call at 0x56048c2
in the 0x5601e50 FDE targets RELATIVE slot 0x64ebc40. This is one checked
caller.

* The first comparison reads 64 bits at RDI and tests for 2. Otherwise
  the low 32 bits are tested for 3. A 3 transfers directly to the drop at
  0x51fc5a3. Other values on that branch copy 0x3e0 bytes from RSI via
  memcpy and hand ownership to 0x5b57860. The normal return bypasses the
  local drop.
* For 2, the callback obtains the 12-byte clock value through 0x64e0990
  before checking byte +0xb68. Zero retains the original. Nonzero loads
  binary64 0.1 from 0x4593e0. The duration call through 0x64e0f70 resolves
  to the [cadence helper](../RE-001-node115-foundation-cadence/README.md)
  at 0x15ed960. The seconds times one billion plus nanoseconds are capped
  at i64::MAX. The clock adjustment calls 0x162a9a0 and 0x16290d0.
  A failed range check or zero date result selects the 12 bytes at
  0x4679d0. Both this value and the scale match the corresponding object
  constants, including the MAX value in the separate base object.
* At 0x51fc59b, 0x4e39e40 receives the state at +8, a timestamp reference
  and a record with the same timestamp followed at +16 by the original
  event pointer. The normal path then releases the event at 0x51c4ee0.
  The cleanup at 0x51fc5b5 calls the same release and resumes unwinding.
  Failure during that cleanup reaches the panic slot at 0x64df4c0.

## Implementation and limits

A raw u64 tag with nested ifs and the same stamp helper gave 503 bytes.
The compiler placed the copy block after the time arithmetic. A match on
a four-variant repr(u64) enum gives the observed ordering and comparison
widths. This is a model of tags 0 through 3. The original enum and the
validity of high bits are unknown. The time helper consumes the sampled
value and the flag. Inlining the expression by hand in the initial
raw-tag probe also changed the stack frame from 0x420 to 0x410.

Both final Rust symbols give **443/494 raw-equal bytes** and all 442
bytes outside the 13 four-byte ELF operands agree. The checker verifies
instruction operands, relocation types, symbol roles and addends, then
places PC32, GOTPCREL and PLT32 fields with the recorded symbol, slot
or stub addresses and S+A-P. All 494 bytes agree after placement. The
checker rejects a mutation at each byte and a shifted send destination.
Only one indexed .text FDE of this size agrees under these masks.
CIE instructions agree excluding the personality displacement, FDE
instructions agree excluding pointer fields and trailing zero padding,
and all 40 LSDA bytes at 0x396ed4 agree. Five tests exercise layout,
both timed routes across midnight, saturation, moves, direct release
and cleanup after a simulated unwind.

The opaque event, state storage, forward, send and drop boundaries
model only the observed ABI and ownership. Their internals, the exact
clock and flag provenance, personality binding, dynamic library bodies,
other callers, global data and whole-component identity remain open.

## Forwarding helper at 0x5b57860

The call at 0x51fc420 enters [0x5b57860,0x5b579f6). Inspect it with
`objdump -d -Mintel --start-address=0x5b57860 --stop-address=0x5b579f6 artifacts/node/115/hl-node`.
[forward.rs](forward.rs) is a second projection of the same arguments,
built separately by the replay script under the same crate and symbol
names. [forward.json](forward.json) records both bodies. This helper
has no separate registration here because its component ownership is
unresolved. The shared destination 0x4e39e40 already belongs to foundation.

* The signed-minimum word at state +0x2e8 skips a timestamped borrow.
  Otherwise this path calls the same clock and 0x4e39e40 directly, with
  no added delay. After either route it saves event +0x220. A cache state
  other than 2 at event +0x300 calls 0x43ccd70 before reading 32 bytes
  from +0x309. This agrees with the [ABCI leaf study](../RE-001-node115-abci-buffered-leaves/README.md).
* At 0x5b57909, 0x57c49f0 receives state +0xf8 and those bytes with a
  reference to the saved word. The loop uses the pointer and count
  at +0x338 and +0x340, stride 336. Each 0x5adfc70 result supplies
  32 bytes to 0x57c5120 along with a reference to the word and
  zero-based index. Even an empty loop reaches the 992-byte move
  to 0x5828a30 with state +0x1f0. Cleanup uses 0x5b222f0, a different
  address from the caller's release. No equivalence between those
  destructors is assumed.
* Isolating the optional observation in an inlined function lets the
  timestamp and index pair share a stack slot. The prior frame allocated
  0x418 bytes instead of 0x408. Both final builds agree on 366/406 raw
  bytes, all 362 outside 11 operands, all placed bytes, the CFI program
  and 48 LSDA bytes. The masked FDE is unique. All 406 mutations and a
  shifted send target are rejected. The two added tests exercise layout,
  the sentinel, cache branch and zero, one and three rows.

Acquire ordering, cache representation, names and the concrete row type
are model choices. The resolver's test data and callback effects are
stand-ins. Neither the resolution algorithm nor a single linked build
of both projections is claimed. Next compare the two release routines
and their nested calls before attempting to unify the projections.
