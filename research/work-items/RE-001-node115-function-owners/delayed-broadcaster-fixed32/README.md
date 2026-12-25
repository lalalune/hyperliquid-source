# RE-001 #11362 · Delayed broadcaster Evm payload and hex dispatch

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7c87b7fc0a78fdbe0afd39720fc31f7cfccc9208. This folder only.
Action-wire with shared MessagePack and EVM dependencies. Static ELF VAs.

## Evidence

The historical owners table has leads for the field and enum and
unknown for 0x298bad0. The current catalogue already compares that
writer through RE-011. The open question here is which implementation
satisfies the enum's Id call, including human-readable mode.

* 0x2755f63 takes record+293. The call at 0x2755f73 reaches the Vec
  broadcaster field, which optionally writes the lowercase key and
  passes RDX as RSI through the tail jump at 0x282deed.
* 0x22ebeb8 sets R14 to payload+1 relative to the tag. Tag 1 writes
  Broadcaster and passes that pointer in R8 at 0x22ebf3f to the Address
  instance from sibling delayed-address-newtype. The other arm writes
  Evm and passes it in RSI at 0x22ebfa3. Only 0 and 1 are modeled.
* The latter call reaches registered Alloy FixedBytes serialization.
  At serializer +26 zero it appends c4 20 and two 16-byte halves.
  Decoded first growth destinations for spare capacity 0, 1, 2 and 33
  are in offline.log. Exactly 34 reaches the copy without growth.
  Nonzero selects 0x followed by 64 lowercase digits. Bit 0x200 of the
  detected feature word selects const-hex SSSE3. The scalar pair loop
  and vector shuffles use the same alphabet at 0x455d40. Vector mask
  at 0x4503b0 is sixteen 0x0f bytes. Both reach the 66-byte string call.
  The two RELATIVE entries identify cache storage and initialization
  destinations. Cache contents at runtime are unknown.

## Implementation and comparison

Reuse archived Rust extracts. Each row covers an entire .eh_frame
FDE starting at the given VA. The log names each source packet and
hashes its metadata, blob and selected body. No new compilation.

| VA | Source record VA | Raw equal | Placed equal | Controller attribution |
|---|---|---:|---:|---|
| 0x282de90 | 0x4e0db30 | 180 | 192/192 | rmp-serde field |
| 0x22ebeb0 | 0x5482ec0 | 476 | 505/505 | action-wire Broadcaster |
| 0x298bad0 | 0x298bad0 | 480 | 511/511 | alloy-primitives FixedBytes 32 |
| 0x2a31790 | 0x2a31790 | 303 | 319/319 | const-hex 1.14.0 |

Four existing windows, zero raw exact, four placed. S-4-P at the 24
listed compiler fields only (kind 2 PC32, 4 PLT32, 9 GOTPCREL).
Zero masks. Each shifted destination and every single-byte low-bit
flip rejected. The enum probe's seq::Id uses serialize_bytes alone.
Its body cannot explain the hex branch. Bind the call to the separate
RE-011 source above for the comparison. The probe Address also stands
in for the concrete implementation. These placements support the
functional owners, without proving the original type spelling, a
single linked build, equivalence of the stand-ins, unwind identity or
any gate. No additional range credit. Next check whether the borrowed
FixedBytes sibling 0x298c640 shares both dispatch slots and SSSE3 data.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, pyelftools. Static reads.

    p=research/work-items/RE-001-node115-function-owners/delayed-broadcaster-fixed32
    python3 -B "$p/replay.py" >work/fixed.log && cmp work/fixed.log "$p/offline.log"

On this base make verify reports a tools/gas_auction_price.py digest
mismatch. make catalogue-check reports stale research/catalogue/components.json.
Neither shared file is changed.
