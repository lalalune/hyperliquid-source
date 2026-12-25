# RE-010 #3917: block event recorders, five `send` instances, the TWAP and order entries, the dispatchers of the perpetual markets 0x51f9c70 and the spot markets 0x51fa7a0, the oracle entry 0x51fb4a0, four event record drops and the end-of-block drain 0x51fd0d0

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison; neither ELF is executed.

## Result

| FDE | Bytes | Raw equal | Relocation fields | Function |
|---|---:|---:|---:|---|
| `0x51ca170..0x51ca4d8` | 872 | 820 | 13 | `Recorder<BookDiff>::send` |
| `0x51ca4e0..0x51ca7c4` | 740 | 656 | 21 | `Recorder<MiscEvent>::send` |
| `0x51ca7d0..0x51cab05` | 821 | 729 | 23 | `Recorder<OrderStatus>::send` |
| `0x51cab10..0x51cae90` | 896 | 796 | 25 | `Recorder<Fill>::send` |
| `0x51cae90..0x51cb28f` | 1,023 | 963 | 15 | `Recorder<Trade>::send` |
| `0x51ce9b0..0x51cee15` | 1,125 | 1,037 | 22 | TWAP change, with `Recorder<Twap>::send` inlined; tail-called at 0x51f9cdb and 0x51fa80b |
| `0x51cee20..0x51cf35c` | 1,340 | 1,262 | 20 | order change; tail-called at 0x51f9fab and 0x51faa2a |
| `0x51f9c70..0x51fa79a` | 2,858 | 2,612 | 62 | perpetual markets: one book event to the recorders that want it; called by 0x593b2f0 (+0x38c) |
| `0x51fa7a0..0x51fb303` | 2,915 | 2,644 | 68 | spot markets: the same without the market line; called by 0x5486720 (+0x273c) and 0x593be40 (+0xad4) |
| `0x51fb4a0..0x51fbe08` | 2,408 | 2,192 | 54 | oracle update of one builder-deployed dex, with `Recorder<OracleUpdate>::send` inlined; called by 0x54cfa90 (+0x11e3) |
| `0x51fd0d0..0x51fe96d` | 6,301 | 5,717 | 148 | drain of all eight recorders, called at 0x5488eab |

Fifteen windows, 26,463 bytes, equal outside relocation fields. They confirm the drain model in `src/bridge/src/finalized_withdrawal.rs`
(`RecordingLedger::end_block`) and the element widths and writers of `RE-012-i3927-block-event-lines`, with these additions.

## What the functions do

```rust
fn send(&mut self, delay: bool, now: NaiveDateTime, event: T, block: Block) {
    match &mut self.mode {                                             // +0xb0 of the recorder
        Mode::EventLine => self.writer.write(now, &event),             // the caller's time
        Mode::ByBlock(events) => events.push(event),
        Mode::Streaming => if let Some(time) = block.time { group(&mut self.writer, [event], block.number, time, delay) }
    }
}
fn group(writer, events, number, time, delay) {
    let now = Utc::now(), plus 0.1 s if delay;
    writer.write(now, &Group { local_time: now, block_time: time, block_number: number, events });
}
twap(change):
    if the TWAP recorder is set: send(delay, utc_now(), Twap { time, state, status, twap_id }, block)
order(change):
    if the order recorder is not set: drop the change and return
    now = utc_now();
    match change {
        Pending { order, user, builder, status, time } => self.pending.push(OrderStatus { hash: None, .. }),   // +0x398
        Done { order, user, hash, builder, status, time } => send(delay, now, OrderStatus { .. }, block),
        Flush => for event in take(&mut self.pending) { send(delay, now, event, block) },
    }
drain:
    let Block { number, time: Some(time) } = self.block else { return };   // +0xb50, +0xb58
    for each of the 8 recorders that is set, in slot order (+0x3b0, 0xc8 each):
        if let Mode::ByBlock(events) = &mut recorder.mode { group(&mut recorder.writer, take(events), number, time, self.delay) }
        if flush { recorder.writer.flush() }
    if flush { flush the writer inside +0x9f0, then the one inside the part at +0 }
```

* The clock is read again for every group, so `local_time` differs between streams of one block. `Mode::EventLine` does not read it.
* An event that arrives in `Streaming` mode before the first block time is dropped without a line.
* The one-element form is an array `[T; 1]` moved into the same helper that takes the drain's vector.
* An order change that waits gets no hash; all events of one flush share one clock reading. The clock is read even if the
  change only waits. A change for a recorder that is not set is dropped, so nothing waits for it.
* The time goes to `send` and to the line writer by value. With a reference, the order entry keeps the end of the time's
  lifetime after the empty batch is freed and does not free it with a tail call (1,341 bytes); with only `send` by value it copies the time
  in the loop (1,358 bytes).
* The part of an order event at +0xa8 is a type of its own, 56 bytes wide and led by an optional list of 32-byte items: the vtables at
  0x64a3ad8 and 0x64a3e28 hold its drop glue 0x51c7b90, size 56 and alignment 8.
* A trade holds a niche wider than its string's near its start (`Option<u64>`, the side's TWAP id fits); with only the string, the
  compiler puts the block number in front of the events and the body differs.
* A fill event is an address and a body with its own drop glue (0x51c4100). A misc event owns, among others, a B-tree map.
* The part at +0 is an `Option` of a two-way enum. Tags 0 and 1 belong to one payload with an optional writer at +0x2e8, tag 2 is
  a bare writer at +8 and tag 3 is `None`. A plain four-variant enum compiles to a range test instead of the target's two equality tests.
* RSI of the drain is never read.

## The dispatcher 0x51f9c70

```rust
fn record(&mut self, event: BookEvent<Match>, meta: &Meta, users: &Users, dexes: &Dexes) {
    match event {
        Diff { level, px, asset, oid, user, way } => if the book diff recorder is set {
            send(delay, utc_now(), BookDiff { coin: name_of(asset), px, level: sizes as f64, oid, user, way }, block)
        }
        Order(change) => self.order(change),          // 0x51cee20
        Twap(change) => self.twap(change),            // 0x51ce9b0
        Done(d) => {
            if the market writer is set { market.matched(d.time, user of side d.way, dexes[asset / 10_000]) }
            if fills are recorded { send(the fill of side d.way, with that side's TWAP id) }
            else if trades are recorded and d.way is the match's own way { send(the trade with both sides) }
        }
        Many | One | Outcome | Store => {}            // released only
    }
}
```

* A match is reported once for each side. The fill recorder takes both reports. The trade recorder takes only the one whose side equals
  the match's own (+0x274 against +0x292), and only if fills are not recorded.
* An asset is split by 10,000 into a table number and an index. `name_of` (0x3915c40) gives an empty name if the number is not this
  table's; the price conversion after it then panics at `l1/src/perp_meta.rs:163:38`. A missing dex table for the market line is an
  error value unwrapped (`Failure`, tag 0x156).
* The market line's function 0x50fd0e0 is modelled as taking the time and the user by value. This is inferred from the dispatcher alone:
  with references the rebuilt body differs in its frame, its register use and both unwind paths. The interface looks the same in
  machine code (four pointers), so 0x50fd0e0 itself does not prove it.
* `matched`, `scale` and `fill` are generic (direct calls to hidden symbols). `name_of`, the order and TWAP entries and `body` are called
  through the GOT.

## The dispatcher 0x51fa7a0

The same `match` for the spot markets, with a 648-byte match (`Event7<Wide>`). Differences:

* No market line and no table of dexes. An asset is a plain index into the pairs at metadata +0x8/+0x10.
* The name (0x45274c0) asks 0x3c087b0 whether the pair's base token is one half of an outcome. If so the asset becomes
  `100_000_000 + 10 * outcome + half`. The label (0x46aa470) is `PURR/USDC` for 0, `@n` below 100,000,000 and `#(n - 100,000,000)` above.
  Both are inlined in the book diff arm. The label stays a call in 0x45274c0 itself because its result is not a local there (cost 260
  against 250); the harness keeps two more callers of the label, as the node has, or it would be merged into its only caller.
* The price scale is the quote token's wei decimals (+0x49) minus the base token's size decimals (+0x48).
* The name is a local that is moved into the record. As a field expression it gives a body of 2,921 bytes with other registers.

## The oracle entry 0x51fb4a0

```rust
fn oracle(&mut self, time: &Time, dex: &Dex, class: u8, inputs: Inputs) {
    if dex.name.is_none() { return }                                    // +0x378 of the dex
    if the market writer is set { market.oracle(time, dex) }            // 0x50feba0
    if the oracle recorder (+0x860) is not set { return }
    let (mut mark, mut spot, mut external) = three empty maps;
    for (kind, asset, px) in the three lists of inputs, with the kinds 0, 1 and 2 {
        map of the kind .insert(name_of(asset), px as f64 / 10^(6 - size decimals));
    }
    send(delay, utc_now(), OracleUpdate { class, mark, spot, external, prices: prices(&dex.state, &dex.meta) }, block)   // 0x38b9f40
}
```

* List 0 fills the second map of the record, list 1 the first and list 2 the third. The harness calls the maps by the field names that
  `RE-012-i3927-block-event-lines` read next to the writer. The names of the kinds follow from that and are inferred.
* The class is the last field of the record (+0xc0) but is stored first, so it is declared first.
* The coin comes from the same `name_of` as in the dispatcher, with its empty fallback. This is visible in the bytes: a lookup that panics
  itself lets GVN merge the two addresses of the metadata row, and the body is two bytes longer (`add rbp, rcx` at +0x32f). With `name_of`
  the empty path is only removed after GVN, so the row address is computed twice, as in the node.
* An asset that is not this dex's panics in the price conversion, `l1/src/perp_meta.rs:163:38`, after the maps of earlier rows are built.
* The three lists are freed on every path, also if nothing is recorded.

## Checks

`census.py` runs the operand check of `RE-010-alt-trading-state-json-decoders/census.py`. In addition, `--callees` requires that the callees
of each function correspond one to one between the harness and the node (`offline.log`). `--verify` rejects a flipped byte.
Two clean builds agree.

## Event records

| Extent | Bytes | Raw equal | Relocations | Record | Reached from |
|---|---:|---:|---:|---|---|
| `0x51affa0..0x51b04b3` | 1,299 | 1,211 | 24 | seven slots, 632-byte matches | 0x51f9c70 +0x4b |
| `0x51b2500..0x51b2a13` | 1,299 | 1,211 | 24 | seven slots, 648-byte matches | 0x51fa7a0 +0x4b |
| `0x51b0ea0..0x51b13a3` | 1,283 | 1,195 | 24 | eight slots, 632-byte matches | 0x5192060 |
| `0x51b3c20..0x51b4123` | 1,283 | 1,197 | 24 | eight slots, 648-byte matches | 0x5192240 |

These are the drop glue of the records a block hands to its recorders: the book journal records of
[RE-006-i3915-book-event-release](../RE-006-i3915-book-event-release/README.md), compiled in this crate. The layouts, the release order
and the seven and eight slot forms come from that packet. New here is that its tag 3 payload is the `OrderChange` of the order entry
(`Pending`, `Done`, `Flush` in declaration order; the glue tests them as 0, 1 and 2) and that this copy has it inlined. The 1,299 and 1,283
byte pairs differ only in field offsets and the element stride. The jump tables are compared arm by arm. This is compiler output, so it is
registered as rust-core and adds no first-party credit.

## Limits

* `harness/base/src` is the unchanged source of `RE-012-node115-abci-latency-record/probe/base`.
  Its line writer prints `Debug`, not JSON. The bodies of the callees are not part of these windows.
* The element types are stand-ins with the right size and owned parts. Plain words stand for fields without drop glue. Names come
  from the stream names and the earlier packets.
* `Recorder::send` compiled for `SystemAction` is not matched here, and no node address is identified for it.
* The names `Pending`, `Done` and `Flush`, `builder`, `hash` and `status`, and the declaration order of the fields, are inferred. The target
  fixes sizes, offsets, owned parts and which fields each arm moves. `Recorders::builder` stands for the line writer's use of the
  builder part and is not a claim about a body.
* `harness/e/src/l1_map` is the source of `RE-001-node115-foundation-l1map-insert-inlined` with `Debug` and `Default` added. Its `insert`
  is equal to 0x4dd8ec0 outside relocation fields; that address is registered there and not claimed here.
* The bodies of `Market::matched`, `Market::oracle`, `oracle::prices`, `perp::fill` and `perp::body` are placeholders behind the right interface. `perp::scale` and
  `sz_to_f64` differ from the node here; their exact rebuilds are in RE-004-i3908-p02i-perp-scale and RE-004-i3908-assets-relocations.
* The harness form of the spot price conversion 0x50be9e0 has two loads in the other order. Taking the token slice before the pair is
  destructured gives the exact 0x50be9e0, but then the copy inside 0x51fa7a0 has these loads in the wrong order. Of the ten
  forms tried, none gave both. 0x50be9e0 is registered from RE-004-i3908-assets-relocations and is not claimed here.
* Components follow the only inventory leads (`RE-001-node115-function-owners`; 0x51ca4e0 has none and goes with 0x51ca7d0). The owning
  crate is not proved. No gate changes.

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3917-block-event-drain
sh $p/build.sh work/event-drain
python3 -B $p/census.py --verify --rebuild work/event-drain/objects
python3 -B $p/census.py --callees work/event-drain/objects
python3 -B tools/run_tests.py --only tests/test_block_event_drain_115.py
```
