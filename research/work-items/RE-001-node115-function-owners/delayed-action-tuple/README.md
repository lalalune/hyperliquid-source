# RE-001 #11362 · Delayed action rows and nested tuple completion

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 59f4d3c2a16b05d0222f3eb367fd415c10453a4f. This folder only.
ABCI consumer, action-wire schema, foundation / vendored-crates helpers.

## Evidence

Following unregistered callers of the sequence finishers in
borrowed-children-finish identified a 3,888-byte collector. The table
previously had only an rmp-serde location lead for 0x21fc220 and
action-wire inventory leads for both row writers. Full ELF .text
E8/E9 scan, file offset VA minus 4096, decoded from actual FDE starts.
No indirect or conditional tail census. All nine hits are calls.

* 0x27551c0 loads delayed_actions (15 bytes), then 0x275531e reaches
  [0x21fc220,0x21fd150). The next field is user_to_n_delayed_actions.
  Attribute the generic sequence operation to rmp-serde with this ABCI
  use. The concrete iterator and original source module remain open.
* Three calls to [0x2755900,0x2755c4a) and five to
  [0x2755c50,0x275611c) all come from that one collector. Both have
  six fields. Record offsets in order are user +272, action +16, id
  (+256 height and +264 tx_index), is_frontend +292, expires_after
  (+0 tag and +8 payload), broadcaster +293. Six loop increments and
  both length multiplications use stride 328. In particular 0x21fcd48
  passes rsp+80 to the owned writer even in the other loop, then the
  counter is read at rsp+112. Two different Action dispatch destinations
  and the shared broadcaster spelling corroborate action-wire ownership.
  Retain one functional owner for each row. No nominal Rust type claim.
* Inner sequence end at 0x21fca69 or 0x21fccb9 precedes tuple end at
  0x21fca8d or 0x21fccdd respectively. Both error branches bypass the
  corresponding tuple end. Outer end at 0x21fcf96 uses 0x227e2e0 again.

## Implementation and comparison

Reuse the Rust 1.95.0 ThinLTO wave4 rmp-serde 1.3.0 SerializeTuple::end
objects and external-slots partial placements via the sibling replay.
All input hashes, original bytes, ELF VAs and decoded instructions are
in offline.log. No fresh build. Place S-4-P at compiler fields only.
Both original and partially placed sources reach the same target without
masks. Each low-bit flip and a redirected first call fail per comparison.

| VA | raw equal | previous equal | placed equal | newly placed offsets |
|---|---:|---:|---:|---|
| 0x22997f0 | 457 | 477 | 489/489 | 109 128 261 327 |
| 0x22999e0 | 295 | 315 | 324/324 | 93 112 278 |

Controller candidates for upgrading two existing dependency windows.
Raw exact 0/2, placed 2/2. No added ranges. Limited branch evaluation
with a present buffer and length equal to buffered size checks both
writers against encode.rs Tuple::end. Empty and fifteen 0x7f bytes
select array, sixteen zeros and short inputs containing 0x80 or 0xff
select bin. No claim that every branch occurs for these tuples.

Negative control for the first-party writer at 0x2755900 uses the
complete RE-022-i3924-delayed-action-vecref-serialize body for 0x3beeb30.
64/842 bytes equal raw. Even excluding the 108 source relocation bytes
leaves 674 differences. Reject it. No row, collector, transitive helper,
vtable, unwind or gate credit. Next isolate the Address writer call at
0x27559b6 versus the earlier inline user formatting path.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools. Static ELF reads only.

```sh
d=research/work-items/RE-001-node115-function-owners/delayed-action-tuple
python3 -B "$d/replay.py" >work/delayed-tuple.log && cmp work/delayed-tuple.log "$d/offline.log"
```
