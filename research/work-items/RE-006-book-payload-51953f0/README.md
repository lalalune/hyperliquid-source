# RE-006 #3915 · BookOrder payloads and OrderDescription on node #115

Orderbook, Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 713d1d0292. Bounded static comparison. No gate change.

## Observations

Which occupied Entry payloads and order-description dispatches survive
comparison to compiled Rust? The four half-open ELF VA ranges below have
complete FDEs. Parent offsets here identify the call opcode in hex.

| Range | Direct caller(s) | Inferred role | Unplaced equal | After placement |
|---|---|---|---:|---:|
| 51953f0..5195867 | 5301f40, 5303bf0 +58 | BookOrder MessagePack | 1045 | 1143/1143 |
| 5193ec0..51945ad | 5196200, 5196660 +24e | OrderDescription pretty JSON | 1631 | 1773/1773 |
| 5194cf0..5195067 | 591d9c0 +172 | BookOrder pretty JSON | 775 | 887/887 |
| 5195070..51953e7 | 591e1a0 +172 | BookOrder pretty JSON | 775 | 887/887 |

Both MessagePack callers use one function. The two JSON payloads share
one unplaced instruction sequence with different bindings. Each target
range counts once, independent of the number of references, object
symbols or builds. The Entry callers and the two OrderCore functions
already have comparisons elsewhere. See [Entry](../RE-006-i3915-entry-levels-link/)
and [OrderCore](../RE-004-i3908-p02g-order-core-pretty/).

## Reproduce

From repo root on Linux x86-64 with Rust 1.95.0 (59807616e), GNU
readelf 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-006-book-payload-51953f0
bash "$p/build.sh"
python3 -B "$p/payload.py" >work/i91/replayed
cmp "$p/offline.log" work/i91/replayed
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script copies the MIT [trading-state Rust probe](../RE-002-node115-trading-state-encoders/harness/)
under work/i91 and keeps its Cargo.lock
`0fedf245a7058bba028daa9679832f617976c6885fde1481a22a78acee81f340`.
It builds each variant twice in separate target directories with
`--offline --locked --release`, opt-level 3, overflow checks, ThinLTO,
16 CGUs and save-temps. No binary is run. To regenerate the artifacts,
pass `--write` to payload.py. Initial publication used `--register` to
invoke the existing hyperliquidity-points registration function with this
packet prefix and the orderbook shard, followed by `make catalogue`.

## Inference and comparison

The probe uses an optional priority rate, emits the TIF field even for
the absent value and uses optional OrderCore size. A separate u64
newtype for the order ID produces the 1143-byte MessagePack writer.
Using a scalar u64 instead produces the 887-byte pretty JSON pair.
These are two alternative probes. This experiment does not establish
the original Rust type definitions or a single build producing all four
matches. The wrapped probe also supplies the description writer.

[records.json](records.json) retains the actual object symbols, field
offsets, types, addends, full raw comparison, address plans, mismatch
indices and selected trial. Slice [raw.bin](raw.bin) and
[bodies.bin](bodies.bin) by the shared offset and end minus start.
All 129 four-byte RELA fields use S+A-P with A=-4, P at the
field and S the selected address, including the slot for GOT references.
The 45 PC32, 74 PLT32 and 10 GOTPCREL fields leave zero masks.
Unplaced bodies agree at 4226/4690 bytes and at every byte outside
these fields. All four placed bodies agree at every byte.

This is target-assisted linking. Peer sites and filters were chosen
after examining #115. The following offsets are displacement positions.

* For p/n/r use references from 5193b10, 51981a0 and 5196200.
  Find i/O/P/u within the unique resting_sz through timestamp sequence
  in the 512-byte neighborhood of r. For MessagePack, use 5195dd0 for
  map, array, string, integer, marker and allocation calls and 51a6310
  for Address. Both parents independently agree on string and allocation
  calls. Search for the compiled t/c/o field helpers by length and code
  outside their object relocations, then require the same string writer
  and key. For o also require the pool reference from 518f830. The c
  helper tail-jumps to 5195dd0.
* For the description, 5195dd0 calls the [MessagePack d writer](../RE-006-order-variants-44f91e0/)
  at 520b570. Its eleven literals supply the JSON code addresses.
  Resolve the eleven object jump table PC32 entries to distinct local
  offsets. Exactly one aligned table in .rodata matches all 44 bytes,
  at 91d2a0. Its entries in order land at decimal offsets 33, 462,
  333, 376, 76, 505, 545, 419, 625, 119, 585. No separate data credit.
  The string escape and integer calls use 5193630 and 506c280. GNU
  readelf confirms the memcpy GLOB_DAT slot from 506c280.
* For pretty JSON use 5196200 and the peer sites in json_plans.
  Requiring the same key writer and a second call to a 321- or 470-byte
  FDE selects one 355- or 233-byte helper respectively. Two 201-byte
  c writers call 1118-byte cores. Both fit the compiled helper outside
  relocations. Try both orientations against the target bytes. Only
  5194cf0 → 520a160 → 5196660 and 5195070 → 5209c50 → 5196200 fit.
  The opposite trials fail at decimal offsets 670 and 671. This
  determines the edges, leaving market names unresolved.

## Controls and limits

[offline.log](offline.log) includes CIE and FDE placements from the
existing twap-duration comparator. Both builds agree, including
alternative symbols with identical unplaced bodies. Frames use zR
without LSDA. Four altered frame fields per check are rejected.
The comparator rejects a low-bit flip at every placed byte, eight
short/long bodies and both swapped JSON placements. The similarly
shaped 281-byte functions at 28e6be0 and 2d42fa0 fail the PriorityKey
literal checks at +3e and +60. Neither receives credit.

No direct helper credit. Of 74 direct-call fields, 49 lead to helpers
matching the representative object's code outside their relocations.
The 25 others reach nine distinct size mismatches. Object/target lengths
are 57ce100 and 57ceba0 713/735, 57cf860 1270/1201, 57d00b0 782/405,
52f7bf0 217/219, 508e5e0 251/252, 5076410 348/355, 4e1c140 259/260
and 5095a00 258/251. Dynamic slot contents, panic path prefixes,
transitive relocations, further data and vtables, complete ownership
and whole-ELF identity remain open. No behavioral claim.

Next isolate promotion of the last ID argument in the 862-byte
449a510 and 4499740 writers. Neither probe emits that length.

Registry note, 2026-12-23: main registered 5193ec0 from RE-004-i3908-p02g-order-core-pretty before this packet
landed. That entry is kept, so this packet registers the other three ranges only.
