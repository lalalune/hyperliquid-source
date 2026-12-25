// MIT. Independent bounded diagnostic behavior for RE-006 #3915.
// Both code families share this observable projection. The model accepts
// already-described fixture edits. No node binary, allocator or TLS involved.
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
type Id = u64;
type Owner = u8; // The fixture expands b to [b; 20].
type Index = usize;
type Levels = BTreeMap<i64, Level>;

#[derive(Default)]
struct Links {
    first: Option<Id>,
    second: Option<Id>,
    more: Vec<Id>,
}
impl Links {
    fn parse(v: &[u64]) -> Self {
        let option = |n| if n == 0 { None } else { Some(n) };
        Self {
            first: option(v[0]),
            second: option(v[1]),
            more: v[2..].to_vec(),
        }
    }
}
struct Order {
    owner: Owner,
    id: Id,
    px: u64,
    sz: u64,
    next: Option<Index>,
    links: Links,
}
struct Level {
    head: Index,
    tail: Index,
    cursor: Index,
}
#[derive(Default)]
struct Book {
    slab: Vec<Option<Order>>,
    index: Vec<(Id, Index)>,
    triggers: BTreeMap<Owner, BTreeMap<Id, Links>>,
    sides: [Levels; 2],
}
impl Book {
    fn rest(&mut self, owner: Owner, side: usize, px: u64, sz: u64) {
        let slot = self.slab.len();
        let id = 100 + slot as Id;
        self.index.push((id, slot));
        self.slab.push(Some(Order {
            owner,
            id,
            px,
            sz,
            next: None,
            links: Links::default(),
        }));
        let key = if side == 0 { -(px as i64) } else { px as i64 };
        self.sides[side]
            .entry(key)
            .and_modify(|level| {
                self.slab[level.tail].as_mut().unwrap().next = Some(slot);
                level.tail = slot;
            })
            .or_insert(Level {
                head: slot,
                tail: slot,
                cursor: slot,
            });
    }

    fn visit(&self, source: char, owner: Owner, links: &Links) {
        for id in links.second.iter().chain(&links.first).chain(&links.more) {
            print!(" {source}{owner}:{id}");
            if !self.index.iter().any(|(k, _)| k == id) {
                print!(" user");
                if let Some(state) = self.triggers.get(&owner) {
                    print!(" trigger");
                    // The target result of this lookup has no confirmed consumer.
                    let _ = state.get(id);
                }
            }
        }
    }

    fn walk(&self, level: &Level, cached: bool) -> Option<&'static str> {
        let mut at = Some(if cached { level.cursor } else { level.head });
        let mut remaining = self.slab.len();
        let mut size = 0;
        while let Some(row) = at.and_then(|i| self.slab.get(i)).and_then(Option::as_ref) {
            assert!(remaining > 0, "cycle outside the fixture domain");
            remaining -= 1;
            print!(" {}{}", if cached { '~' } else { '@' }, row.id);
            if (row.px as i64) < 0 {
                return Some(if cached {
                    "cursor-negative"
                } else {
                    "negative"
                });
            }
            if !cached {
                size = add_size(size, row.sz, "level");
            }
            at = row.next;
        }
        None
    }

    fn check(&self, mode: u32) -> &'static str {
        if mode == 0 {
            return "return";
        }
        let [bid, ask] = self
            .sides
            .each_ref()
            .map(|levels| levels.keys().next().map_or(0, |k| k.unsigned_abs()));
        print!(" best={bid}/{ask}");
        if bid != 0 && ask != 0 && bid >= ask {
            return "cross";
        }
        for &(id, slot) in &self.index {
            print!(" index={id}/{slot}");
            if let Some(Some(row)) = self.slab.get(slot) {
                self.visit('o', row.owner, &row.links);
            }
        }
        for (&owner, state) in &self.triggers {
            for links in state.values() {
                self.visit('t', owner, links);
            }
        }
        let mut total = 0;
        for row in self.slab.iter().flatten() {
            print!(" #{}", row.id);
            total = add_size(total, row.sz, "slab");
        }
        for cached in [false, true] {
            for levels in &self.sides {
                for level in levels.values() {
                    if let Some(stop) = self.walk(level, cached) {
                        return stop;
                    }
                }
            }
        }
        "return"
    }
}

fn add_size(previous: u64, value: u64, context: &str) -> u64 {
    if previous.checked_add(value).is_none() {
        print!(" {context}-overflow");
    }
    let result = previous.saturating_add(value);
    print!(" +{result}");
    result
}

fn main() {
    let mut b = Book::default();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let op = parts.next().unwrap();
        let v: Vec<u64> = parts.map(|v| v.parse().unwrap()).collect();
        let i = v.first().copied().unwrap_or(0) as usize;
        match op {
            "reset" => b = Book::default(),
            "rest" => b.rest(i as Owner, v[1] as usize, v[2], v[3]),
            "links" => b.slab[i].as_mut().unwrap().links = Links::parse(&v[1..]),
            "state" => {
                b.triggers.entry(i as Owner).or_default();
            }
            "trigger" => {
                b.triggers
                    .entry(i as Owner)
                    .or_default()
                    .insert(v[1], Links::parse(&v[2..]));
            }
            "free" => b.slab[i] = None,
            "slot" => b.index[i].1 = v[1] as Index,
            "remove-index" => b.index.clear(),
            "size" => b.slab[i].as_mut().unwrap().sz = v[1],
            "px" => b.slab[i].as_mut().unwrap().px = v[1],
            "head" => b.sides[i].first_entry().unwrap().get_mut().head = v[1] as Index,
            "cursor" => b.sides[i].first_entry().unwrap().get_mut().cursor = v[1] as Index,
            "cut" => b.slab[i].as_mut().unwrap().next = None,
            "key" => {
                let (_, level) = b.sides[i].pop_first().unwrap();
                let key = v[1] as i64;
                b.sides[i].insert(if i == 0 { -key } else { key }, level);
            }
            "run" => {
                let result = b.check(i as u32);
                println!(" {result}");
            }
            _ => panic!("unknown fixture edit: {op}"),
        }
    }
}
