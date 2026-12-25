//! Eight event recorders in front of the block header, and the drain at the end of a block.
use base::records::Writer;
use events::{book::{Dex, Dexes, Done, Match, Users, Wide}, oracle, perp::{self, Meta}, spot, *};
use std::cell::Cell;
use chrono::{NaiveDateTime, Utc};
use node115_base::time::{utc_now, Sample};

/// What a recorder does with an event.
pub enum Mode<T> { EventLine, ByBlock(Vec<T>), Streaming }
#[repr(C)]
pub struct Recorder<T> { writer: Writer, mode: Mode<T> }
#[derive(Debug)]
pub struct Group<E> { local_time: NaiveDateTime, block_time: NaiveDateTime, block_number: u64, events: E }

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Block { number: u64, time: Option<NaiveDateTime> }

#[repr(u64)] pub enum Part { A, B }
#[repr(C)] pub struct Full { part: Part, words: [u64; 92], writer: Option<Writer> }
pub enum Head { Full(Full), Timed(Writer) }
#[repr(C)]
pub struct Market { name: String, writer: Writer, words: [u64; 19] }
impl Market {
    /// 0x50feba0: only its interface is modelled.
    pub fn oracle<M>(&mut self, time: &events::Time, dex: &oracle::Dex) {
        opaque(&raw const *self as *const u8);
        opaque(&raw const *time as *const u8);
        long(&raw const *dex as *const u8);
        long(&raw const *dex as *const u8);
        long(&raw const *dex as *const u8);
        long(&raw const *dex as *const u8);
    }
    /// 0x50fd0e0: only its interface is modelled. It copies the user and keeps a pointer to its own copy of the time.
    pub fn matched<M>(&mut self, time: events::Time, user: Address, dex: &Dex) {
        let line = (user, 1u64);
        opaque(&raw const *self as *const u8);
        opaque(&raw const time as *const u8);
        long(&raw const line as *const u8);
        opaque(&raw const *dex as *const u8);
    }
}

#[repr(C)]
pub struct Recorders {
    /// Another part of the state. Only its tag and its line writer are read here.
    head: Option<Head>,
    /// Order events that wait for the end of a batch (0x51cee20).
    pending: Vec<OrderStatus>,
    trades: Option<Recorder<Trade>>,
    fills: Option<Recorder<Fill>>,
    book_diffs: Option<Recorder<BookDiff>>,
    twaps: Option<Recorder<Twap>>,
    orders: Option<Recorder<OrderStatus>>,
    misc: Option<Recorder<MiscEvent>>,
    oracles: Option<Recorder<OracleUpdate>>,
    actions: Option<Recorder<SystemAction>>,
    market: Option<Market>,
    block: Block,
    delay: bool,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Writer>() == 0xb0 && size_of::<Option<Head>>() == 0x398 && size_of::<Recorder<Trade>>() == 0xc8);
    assert!(size_of::<Trade>() == 0xe8 && size_of::<Fill>() == 0x140 && size_of::<BookDiff>() == 0x58 && size_of::<Twap>() == 0xa8);
    assert!(size_of::<OrderStatus>() == 0x128 && size_of::<MiscEvent>() == 0xf8 && size_of::<OracleUpdate>() == 0xc8 && size_of::<SystemAction>() == 0x130);
    assert!(offset_of!(Recorders, trades) == 0x3b0 && offset_of!(Recorders, market) == 0x9f0 && offset_of!(Recorders, block) == 0xb50 && offset_of!(Recorders, delay) == 0xb68);
    assert!(offset_of!(Full, writer) == 0x2e8);
};

/// The clock reading, 0.1 s later if the state asks for it.
fn stamp(now: Sample, delay: bool) -> Sample { if delay { now + 0.1 } else { now } }

/// Writes the events of one block, or a single event, under the block header.
fn group<E: std::fmt::Debug>(writer: &mut Writer, events: E, number: u64, time: NaiveDateTime, delay: bool) {
    let now = stamp(Sample(Utc::now().naive_utc()), delay);
    writer.write(now.0, &Group { events, local_time: now.0, block_time: time, block_number: number });
}

impl<T: std::fmt::Debug> Recorder<T> {
    fn finish(&mut self, number: u64, time: NaiveDateTime, delay: bool, flush: bool) {
        if let Mode::ByBlock(events) = &mut self.mode {
            let events = std::mem::take(events);
            group(&mut self.writer, events, number, time, delay);
        }
        if flush { self.writer.flush() }
    }
}

impl<T: std::fmt::Debug> Recorder<T> {
    /// 0x51ca170, 0x51ca4e0, 0x51ca7d0, 0x51cab10 and 0x51cae90. One event: its own line, the block's buffer, or a line with the block header.
    pub fn send(&mut self, delay: bool, now: NaiveDateTime, event: T, block: Block) {
        match &mut self.mode {
            Mode::EventLine => self.writer.write(now, &event),
            Mode::ByBlock(events) => events.push(event),
            Mode::Streaming => {
                let Some(time) = block.time else { return };
                let number = block.number;
                group(&mut self.writer, [event], number, time, delay);
            }
        }
    }
}

/// Keeps the eight instances.
#[inline(never)]
pub fn sends() {
    use std::hint::black_box as b;
    b(Recorders::fill as *const ()); b(Recorders::record as *const ()); b(Recorders::record_spot as *const ()); b(spot::users::first as *const ()); b(spot::users::second as *const ()); b(Recorders::oracle as *const ()); b(Prices::insert as *const ()); b(Recorders::change as *const ());
    { use events::book::*; b(std::ptr::drop_in_place::<Event7<Perp>> as *const ()); b(std::ptr::drop_in_place::<Event7<Spot>> as *const ()); b(std::ptr::drop_in_place::<Event8<Perp>> as *const ()); b(std::ptr::drop_in_place::<Event8<Spot>> as *const ()); } b(Market::matched::<()> as *const ()); b(Market::oracle::<()> as *const ()); b(Recorders::builder as *const ());
    b(Recorder::<Trade>::send as *const ()); b(Recorder::<Fill>::send as *const ()); b(Recorder::<BookDiff>::send as *const ());
    b(Recorder::<OrderStatus>::send as *const ()); b(Recorder::<MiscEvent>::send as *const ());
    b(Recorder::<SystemAction>::send as *const ());
}

impl Recorders {
    /// One side of a match, for the market line, the fills and the trades. A trade is not sent if fills are recorded.
    #[inline]
    fn done(&mut self, done: Done<Match>, meta: &Meta, users: &Users, dexes: &Dexes) {
        if let Some(market) = &mut self.market {
            let way = done.way;
            let time = done.m.time;
            let dex = dexes.of(done.m.asset);
            market.matched::<()>(time, done.m.side(way).user, dex);
        }
        match (&mut self.fills, &mut self.trades) {
            (Some(r), _) => {
                let twap = done.m.side(done.way).twap;
                let (user, raw) = perp::fill::<()>(&done, meta, users);
                let (fee, closed, builder) = (raw.fee, raw.closed, raw.builder);
                let mut body = perp::body(&raw);
                body.builder = builder;
                body.twap = twap;
                body.fee = fee;
                body.closed = closed;
                r.send(self.delay, utc_now(), Fill(user, body), self.block);
            }
            (None, Some(r)) => {
                let way = done.way;
                let (asset, px) = (done.m.asset, done.m.px);
                let index = Cell::new(asset);
                let Done { m: Match { sides, sz, time, way: own, .. }, hash, a, b, .. } = done;
                if way == own {
                    let coin = Meta::name_of(asset, meta);
                    let sides = perp::scale::<()>(sides, &index, meta);
                    let coin = coin;
                    let px = if px == 0 { 0.0 } else { perp::px_to_f64::<()>(px, asset, meta) };
                    let sz = perp::sz_to_f64::<()>(sz, asset, meta);
                    let hash = hash.unwrap_or_default();
                    let trade = Trade { sides, coin, px, sz, hash, time, a, b, way: way as u8 };
                    r.send(self.delay, utc_now(), trade, self.block)
                }
            }
            _ => {}
        }
    }
    /// One side of a spot match.
    #[inline]
    fn done_spot(&mut self, done: Done<Wide>, meta: &spot::Meta, users: &Users) {
        match (&mut self.fills, &mut self.trades) {
            (Some(r), _) => {
                let twap = done.m.side(done.way).twap;
                let (user, raw) = spot::fill::<()>(&done, meta, users);
                let (fee, closed, builder) = (raw.fee, raw.closed, raw.builder);
                let mut body = perp::body(&raw);
                body.builder = builder;
                body.twap = twap;
                body.fee = fee;
                body.closed = closed;
                r.send(self.delay, utc_now(), Fill(user, body), self.block);
            }
            (None, Some(r)) => {
                let way = done.way;
                let (asset, px) = (done.m.asset, done.m.px);
                let index = Cell::new(asset);
                let Done { m: Wide { sides, sz, time, way: own, .. }, hash, a, b, .. } = done;
                if way == own {
                    let coin = spot::Meta::name_of(asset, meta);
                    let sides = spot::scale::<()>(sides, &index, meta);
                    let coin = coin.0;
                    let px = if px == 0 { 0.0 } else { spot::px_to_f64::<()>(px, asset, meta) };
                    let sz = spot::sz_to_f64::<()>(sz, asset, meta);
                    let hash = hash.unwrap_or_default();
                    let trade = Trade { sides, coin, px, sz, hash, time, a, b, way: way as u8 };
                    r.send(self.delay, utc_now(), trade, self.block)
                }
            }
            _ => {}
        }
    }
    /// 0x51ce9b0. A TWAP change is sent at once.
    #[inline(never)]
    pub fn twap(&mut self, TwapChange { time, state, status, twap_id }: TwapChange) {
        if let Some(r) = &mut self.twaps {
            let event = Twap { time, state, status, twap_id };
            r.send(self.delay, utc_now(), event, self.block)
        }
    }

    /// 0x51cee20. An order change either waits for the end of its batch, is sent at once, or ends the batch.
    #[inline(never)]
    pub fn order(&mut self, change: OrderChange) {
        let Some(r) = &mut self.orders else { return };
        let now = utc_now();
        match change {
            OrderChange::Pending { order, user, builder, status, time } => self.pending.push(OrderStatus { time, user, hash: None, builder, status, order }),
            OrderChange::Done { order, user, hash, builder, status, time } => {
                let event = OrderStatus { time, user, hash, builder, status, order };
                r.send(self.delay, now, event, self.block)
            }
            OrderChange::Flush => {
                let events = std::mem::take(&mut self.pending);
                if !events.is_empty() {
                    for event in events { r.send(self.delay, now, event, self.block) }
                }
            }
        }
    }

    /// 0x51f9c70. Hands one event of a block to the recorders that want it.
    #[inline(never)]
    pub fn record(&mut self, event: BookEvent<Match>, meta: &Meta, users: &Users, dexes: &Dexes) {
        match event {
            BookEvent::Diff { level, px, asset, oid, user, way } => if let Some(r) = &mut self.book_diffs {
                r.send(self.delay, utc_now(), BookDiff { coin: meta.name(asset), px: meta.px(px, asset), level: meta.level(level, asset), oid, user, way: way as u8 }, self.block)
            },
            BookEvent::Order(change) => self.order(change),
            BookEvent::Twap(change) => self.twap(change),
            BookEvent::Done(d) => self.done(d, meta, users, dexes),
            BookEvent::Many(_) | BookEvent::One(_) | BookEvent::Outcome(_) | BookEvent::Store(_) => {}
        }
    }
    /// 0x51fa7a0. The same for the spot markets, which have no market line.
    #[inline(never)]
    pub fn record_spot(&mut self, event: BookEvent<Wide>, meta: &spot::Meta, users: &Users) {
        match event {
            BookEvent::Diff { level, px, asset, oid, user, way } => if let Some(r) = &mut self.book_diffs {
                r.send(self.delay, utc_now(), { let coin = meta.name(asset); BookDiff { coin: coin.0, px: meta.px(px, asset), level: meta.level(level, asset), oid, user, way: way as u8 } }, self.block)
            },
            BookEvent::Order(change) => self.order(change),
            BookEvent::Twap(change) => self.twap(change),
            BookEvent::Done(d) => self.done_spot(d, meta, users),
            BookEvent::Many(_) | BookEvent::One(_) | BookEvent::Outcome(_) | BookEvent::Store(_) => {}
        }
    }
    /// 0x51fb4a0. The inputs of an oracle update by coin, with the prices that came out.
    #[inline(never)]
    pub fn oracle(&mut self, time: &events::Time, dex: &oracle::Dex, class: u8, inputs: oracle::Inputs) {
        if dex.name.is_none() { return }
        if let Some(market) = &mut self.market { market.oracle::<()>(time, dex) }
        let Some(r) = &mut self.oracles else { return };
        let (state, meta) = (&dex.state, &dex.meta);
        let mut mark = Prices::default();
        let mut spot = Prices::default();
        let mut external = Prices::default();
        for (kind, asset, px) in inputs.rows() {
            let map = match kind { oracle::Kind::Spot => &mut spot, oracle::Kind::Mark => &mut mark, oracle::Kind::External => &mut external };
            map.insert(meta.name(asset), meta.px(px, asset));
        }
        let event = OracleUpdate { update_class: class, mark_px_inputs: mark, spot_px_inputs: spot, external_perp_px_inputs: external, oracle_pxs: oracle::prices(state, meta) };
        r.send(self.delay, utc_now(), event, self.block)
    }
    #[inline(never)]
    pub fn change(&mut self, change: TwapChange) { self.twap(change) }

    /// Takes the address of the builder's drop glue in this unit. The node has it in the vtables at 0x64a3ad8 and 0x64a3e28.
    #[inline(never)]
    pub fn builder(event: &OrderStatus) -> &dyn std::fmt::Debug { &event.builder }

    /// A second user of the fill body's drop glue, which the node keeps out of line (0x51c4100).
    #[inline(never)]
    pub fn fill(&mut self, now: &NaiveDateTime, user: [u8; 20], fill: FillBody) {
        if let Some(r) = &mut self.fills { r.send(self.delay, *now, Fill(user, fill), self.block) }
    }

    /// 0x51fd0d0. The second argument is passed by the caller and never read.
    #[inline(never)]
    pub fn finish_block(&mut self, _unread: &u64, flush: bool) {
        let Block { number, time: Some(time) } = self.block else { return };
        if let Some(r) = &mut self.trades { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.fills { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.book_diffs { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.twaps { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.orders { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.misc { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.oracles { r.finish(number, time, self.delay, flush) }
        if let Some(r) = &mut self.actions { r.finish(number, time, self.delay, flush) }
        if let Some(m) = &mut self.market { if flush { m.writer.flush() } }
        if flush {
            match &mut self.head {
                Some(Head::Timed(w)) => w.flush(),
                Some(Head::Full(f)) => if let Some(w) = &mut f.writer { w.flush() },
                None => {}
            }
        }
    }
}
