//! Slot 10 (0x3d26c30). History and current state share a layout,
//! but use distinct destinations. All offsets below are byte offsets.
//! See RE-009-i11359-compact-c-staking for the keyed visitor traces.
use super::{
    Stream,
    address_sets::append_members,
    group, optional,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

type Child = Option<ReductionNode>;
fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn tag(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn column(rows: &[&[u8]], at: usize, n: usize) -> Child {
    let mut out = Stream::new();
    for b in rows {
        out.append(&b[at..at + n]);
    }
    out.finish()
}
fn quantity(rows: &[&[u8]], at: usize) -> Child {
    with_unit(column(rows, at, 8))
}
fn clocks(rows: &[&[u8]], at: usize) -> Child {
    let mut out = Stream::new();
    for b in rows {
        out.time(&b[at..at + 12]);
    }
    out.finish()
}
fn optional_clocks(rows: &[&[u8]], at: usize) -> ReductionNode {
    let mut out = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        let present = tag(b, at) != 0;
        if present {
            out.time(&b[at..at + 12]);
        }
        tags.word(u64::from(present));
    }
    group([out.finish(), tags.finish()])
}
fn unit() -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[]))
}
fn dwords(rows: &[&[u8]], at: usize) -> ReductionNode {
    let mut zeros = Stream::new();
    for _ in rows {
        zeros.word(0);
    }
    group([column(rows, at, 4), zeros.finish()])
}
fn tags(rows: &[&[u8]], at: usize, n: u8) -> Child {
    let mut out = Stream::new();
    for row in rows {
        if row[at] >= n {
            return None;
        }
        out.word(u64::from(row[at]));
    }
    Some(group([out.finish()]))
}
fn pair(b: &[u8], at: usize) -> Child {
    Some(group([column(&[b], at + 8, 8), column(&[b], at, 8)]))
}

struct State<'a> {
    reader: Reader<'a>,
    inputs: &'a BTreeMap<u64, &'a [u8]>,
    used: BTreeSet<u64>,
}

#[derive(Clone, Copy)]
enum Key {
    Address,
    Word,
    Time,
    Hash,
    Unit,
}
impl Key {
    fn width(self) -> usize {
        match self {
            Self::Address => 20,
            Self::Word => 8,
            Self::Time => 12,
            Self::Hash => 32,
            Self::Unit => 0,
        }
    }
}
impl<'a> State<'a> {
    // Set nodes, rings, strings and vectors all own their input buffers.
    fn claim(&mut self, field: &[u8], at: usize) -> Option<()> {
        if word(field, at) != 0 && !self.used.insert(word(field, 8)) {
            return None;
        }
        Some(())
    }
    fn strings(&mut self, rows: &[&[u8]], at: usize) -> Child {
        let mut text = Stream::new();
        for row in rows {
            let field = &row[at..at + 24];
            self.claim(field, 16)?;
            let name = self.reader.vector(field, 1)?;
            std::str::from_utf8(name).ok()?;
            text.word(name.len() as u64);
            text.append(name);
        }
        text.finish()
    }
    fn addresses(&mut self, rows: &[&[u8]], at: usize) -> Child {
        let mut out = Stream::new();
        for row in rows {
            append_members(&row[at..at + 24], self.inputs, &mut self.used, &mut out)?;
        }
        Some(group([out.finish(), column(rows, at + 16, 8)]))
    }

    // 0x450f180 places keys eight bytes into the node. Its separators
    // are members too. Parent links and child edge indices are validated.
    fn integers(&mut self, b: &[u8]) -> Child {
        let count = usize::try_from(word(b, 16)).ok()?;
        let height = word(b, 8);
        let mut keys = Vec::new();
        if count != 0 {
            if height > u64::from(count.ilog2()) || count > self.inputs.len().saturating_mul(11) {
                return None;
            }
            enum Visit<'b> {
                Node(u64, u64, u64, usize),
                Key(&'b [u8]),
            }
            let mut pending = vec![Visit::Node(word(b, 0), height, 0, 0)];
            let mut seen = BTreeSet::new();
            while let Some(visit) = pending.pop() {
                let (id, h, parent, edge) = match visit {
                    Visit::Key(key) => {
                        if keys.len() == count || !seen.insert(key) {
                            return None;
                        }
                        keys.push(key);
                        continue;
                    }
                    Visit::Node(id, h, parent, edge) => (id, h, parent, edge),
                };
                let bytes = *self.inputs.get(&id)?;
                if id == 0 || !self.used.insert(id) || bytes.len() < 56 || word(bytes, 0) != parent
                {
                    return None;
                }
                let n = u16::from_le_bytes(bytes[54..56].try_into().ok()?) as usize;
                if !(1..=11).contains(&n)
                    || (parent != 0
                        && u16::from_le_bytes(bytes[52..54].try_into().ok()?) as usize != edge)
                {
                    return None;
                }
                if h > 0 && bytes.len() < 56 + 8 * (n + 1) {
                    return None;
                }
                for i in (0..=n).rev() {
                    if i < n {
                        pending.push(Visit::Key(&bytes[8 + 4 * i..12 + 4 * i]));
                    }
                    if h > 0 {
                        pending.push(Visit::Node(word(bytes, 56 + 8 * i), h - 1, id, i));
                    }
                }
            }
            if keys.len() != count {
                return None;
            }
        }
        Some(group([
            (!keys.is_empty()).then(|| dwords(&keys, 0)),
            Some(word_leaf(count as u64)),
        ]))
    }

    fn map(
        &mut self,
        rows: &[&[u8]],
        at: usize,
        key: Key,
        stride: usize,
        offset: usize,
        project: impl FnOnce(&mut Self, &[&'a [u8]]) -> Child,
    ) -> Child {
        let layout = match (key, stride, offset) {
            (Key::Address, 40, 24) => Some(Collection::MscTags),
            (Key::Word, 80, 8) => Some(Collection::Heights),
            (Key::Word, 32, 8) => Some(Collection::DexSeries),
            (Key::Address, 112, 24) => Some(Collection::Accounts),
            (Key::Address, 56, 24) => Some(Collection::SpotOwners),
            (Key::Address, 48, 24) => Some(Collection::AddressDwords),
            (Key::Address, 64, 24) => Some(Collection::CStakingAddr40),
            (Key::Hash, 160, 32) => Some(Collection::CStakingHashes),
            (Key::Address, 32, 20) => Some(Collection::AddressTimes),
            (Key::Unit, 64, 0) => Some(Collection::Pairs),
            (Key::Time, 40, 16) => Some(Collection::Schedule),
            (Key::Address, 32, 24) => Some(Collection::Balances),
            (Key::Address, 48, 20) => Some(Collection::CStakingEvents),
            // Uninhabited `NoVoter` key (0x37cd3f0 panics on non-empty tree).
            (Key::Unit, 12, 0) => None,
            _ => return None,
        };
        let mut key_slices = Vec::new();
        let mut val_slices = Vec::new();
        for row in rows {
            let field = &row[at..at + 32];
            self.claim(field, 24)?;
            let pairs: Vec<(&'a [u8], &'a [u8])> = if let Some(col) = layout {
                col.rows(&mut self.reader, field)?
            } else {
                self.reader
                    .records(field, stride)?
                    .into_iter()
                    .map(|r| (&r[..0], &r[offset..]))
                    .collect()
            };
            if key.width() != 0 {
                let mut seen = BTreeSet::new();
                for (k, _) in &pairs {
                    if !seen.insert(*k) {
                        return None;
                    }
                }
            }
            for (k, v) in pairs {
                key_slices.push(k);
                val_slices.push(v);
            }
        }
        let lengths = column(rows, at + 24, 8);
        if val_slices.is_empty() {
            return Some(group([None, None, lengths]));
        }
        let keys = match key {
            Key::Unit => unit(),
            Key::Time => clocks(&key_slices, 0)?,
            _ => column(&key_slices, 0, key.width())?,
        };
        Some(group([
            Some(keys),
            Some(project(self, &val_slices)?),
            lengths,
        ]))
    }

    fn current(&mut self, rows: &[&[u8]]) -> Child {
        let mut values = Stream::new();
        let mut tags = Stream::new();
        for row in rows {
            let t = tag(row, 0);
            if t > 1 {
                return None;
            }
            if t == 1 {
                values.word(word(row, 8));
            }
            tags.word(u64::from(t));
        }
        let amounts = self.map(rows, 16, Key::Address, 40, 24, |_, v| {
            Some(group([quantity(v, 0), quantity(v, 8)]))
        })?;
        Some(group([
            Some(group([values.finish(), tags.finish()])),
            Some(amounts),
            Some(self.addresses(rows, 48)?),
        ]))
    }
    fn first_history(&mut self, b: &[u8]) -> Child {
        let snapshots = self.map(&[b], 72, Key::Word, 80, 8, Self::current)?;
        let history = group([column(&[b], 104, 8), Some(snapshots)]);
        Some(group([
            Some(history),
            Some(self.current(&[b])?),
            column(&[b], 112, 8),
            column(&[b], 120, 8),
            column(&[b], 128, 8),
        ]))
    }
    fn second_history(&mut self, b: &[u8]) -> Child {
        let snapshots = self.map(&[b], 0, Key::Word, 32, 8, |s, v| s.addresses(v, 0))?;
        let history = group([column(&[b], 32, 8), Some(snapshots)]);
        Some(group([
            Some(history),
            Some(self.addresses(&[b], 48)?),
            column(&[b], 40, 8),
            column(&[b], 72, 8),
            column(&[b], 80, 8),
        ]))
    }
    fn records(&mut self, b: &[u8]) -> Child {
        self.map(&[b], 208, Key::Address, 112, 24, |s, v| {
            Some(group([
                Some(dwords(v, 56)),
                Some(s.strings(v, 0)?),
                Some(s.strings(v, 24)?),
                column(v, 80, 1),
                column(v, 48, 8),
                column(v, 60, 20),
            ]))
        })
    }
    fn balances(&mut self, b: &[u8]) -> Child {
        let first = self.map(&[b], 240, Key::Address, 56, 24, |s, v| {
            s.map(v, 0, Key::Address, 48, 24, |_, values| {
                Some(group([clocks(values, 8), quantity(values, 0)]))
            })
        })?;
        let second = self.map(&[b], 272, Key::Address, 64, 24, |s, v| {
            let inner = s.map(v, 0, Key::Address, 48, 24, |_, values| {
                Some(group([
                    quantity(values, 0),
                    quantity(values, 8),
                    column(values, 16, 8),
                ]))
            })?;
            Some(group([quantity(v, 32), Some(inner)]))
        })?;
        Some(group([Some(first), Some(second)]))
    }
    fn hashes(&mut self, b: &[u8]) -> Child {
        self.map(&[b], 304, Key::Hash, 160, 32, |s, v| {
            let inner = s.map(v, 48, Key::Address, 40, 24, |_, values| {
                Some(group([Some(tags(values, 8, 3)?), column(values, 0, 8)]))
            })?;
            Some(group([
                Some(s.strings(v, 0)?),
                Some(s.strings(v, 24)?),
                clocks(v, 88),
                Some(inner),
                column(v, 100, 20),
                column(v, 80, 8),
                Some(tags(v, 120, 4)?),
            ]))
        })
    }
    fn address_times(&mut self, rows: &[&[u8]], at: usize) -> Child {
        self.map(rows, at, Key::Address, 32, 20, |_, v| clocks(v, 0))
    }
    fn tracker(&mut self, b: &[u8]) -> Child {
        let name = self.strings(&[b], 0)?;
        let entries = self.map(&[b], 24, Key::Address, 64, 24, |s, v| {
            let mut tags = Stream::new();
            let mut payload = false;
            for row in v {
                match row[32] {
                    0 => payload = true,
                    1 => {}
                    _ => return None,
                }
                tags.word(u64::from(row[32]));
            }
            let kind = group([payload.then(unit), tags.finish()]);
            let inner = s.map(v, 0, Key::Unit, 64, 0, |s, values| {
                let left = s.address_times(values, 0)?;
                let right = s.map(values, 32, Key::Unit, 12, 0, |_, times| clocks(times, 0))?;
                Some(group([Some(left), Some(right)]))
            })?;
            Some(group([Some(kind), Some(inner)]))
        })?;
        Some(group([
            Some(name),
            Some(ReductionNode::Nested(Vec::new())),
            Some(entries),
        ]))
    }
    fn by_time(&mut self, b: &[u8]) -> Child {
        let first = self.map(&[b], 584, Key::Time, 40, 16, |s, v| {
            let mut items = Vec::new();
            for row in v {
                s.claim(row, 16)?;
                items.extend(s.reader.vector(row, 32)?.chunks_exact(32));
            }
            let pairs =
                (!items.is_empty()).then(|| group([column(&items, 8, 20), quantity(&items, 0)]));
            Some(group([pairs, column(v, 16, 8)]))
        })?;
        let second = self.map(&[b], 616, Key::Address, 40, 24, |_, v| {
            Some(group([quantity(v, 0), column(v, 8, 8)]))
        })?;
        Some(group([Some(first), Some(second)]))
    }
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0xd88..0x10e8];
    let mut s = State {
        reader: Reader::new(inputs),
        inputs,
        used: BTreeSet::new(),
    };
    let limit = match tag(b, 136) {
        0 => optional(None),
        1 => optional(quantity(&[b], 144)),
        _ => return None,
    };
    let transfers = s.map(&[b], 488, Key::Address, 56, 24, |_, v| {
        Some(group([column(v, 8, 20), column(v, 0, 8)]))
    })?;
    let amounts = s.map(&[b], 520, Key::Address, 32, 24, |_, v| quantity(v, 0))?;
    let dated = s.map(&[b], 552, Key::Address, 48, 24, |_, v| {
        Some(group([quantity(v, 0), Some(optional_clocks(v, 8))]))
    })?;
    let events = s.map(&[b], 648, Key::Address, 48, 20, |_, v| {
        Some(group([clocks(v, 0), clocks(v, 12), column(v, 24, 1)]))
    })?;
    Some(ReductionRow {
        index: 10,
        value: group([
            Some(s.first_history(b)?),
            Some(s.addresses(&[b], 728)?),
            column(&[b], 860, 1),
            Some(s.addresses(&[b], 752)?),
            Some(s.records(b)?),
            Some(s.balances(b)?),
            Some(s.hashes(b)?),
            pair(b, 680),
            Some(s.second_history(&b[336..424])?),
            Some(s.tracker(&b[152..208])?),
            Some(s.address_times(&[b], 424)?),
            Some(s.address_times(&[b], 456)?),
            Some(transfers),
            Some(limit),
            pair(b, 696),
            Some(amounts),
            pair(b, 712),
            Some(dated),
            Some(s.by_time(b)?),
            quantity(&[b], 776),
            Some(s.addresses(&[b], 784)?),
            Some(s.integers(&b[808..832])?),
            Some(events),
            clocks(&[b], 848),
            column(&[b], 832, 8),
            column(&[b], 840, 8),
        ]),
    })
}
