//! Harness for node #115 0x3915c40: look up the String stored for an asset id and clone it.
//! The asset id is split as id / 10000 (must equal the table index held at +0x50) and id % 10000
//! (index into a Vec of 32-byte entries whose first field is a String). Not found gives String::new().
//! Type and field names are stand-ins; only the layout and the control flow are read from #115. MIT.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Entry {
    pub name: String,
    pub extra: u64,
}

pub struct AssetNames {
    pub entries: Vec<Entry>,
    pub other: [u64; 7],
    pub index: u64,
}

impl AssetNames {
    /// Called through the GOT in #115 (from 0x51f9c70), so the sret ABI is kept: the harness
    /// takes its address. The mutable out binding gives the separate zero-length store path.
    #[inline(never)]
    pub fn name_of(asset: u64, t: &AssetNames) -> String {
        let mut out = String::new();
        if asset / 10000 == t.index {
            if let Some(e) = t.entries.get((asset % 10000) as usize) {
                out = e.name.clone();
            }
        }
        out
    }
}

fn main() {
    let t = AssetNames {
        entries: vec![Entry { name: black_box(String::from("abc")), extra: 1 }],
        other: [0; 7],
        index: black_box(1),
    };
    let t = black_box(&t);
    let f: fn(u64, &AssetNames) -> String = black_box(AssetNames::name_of as fn(u64, &AssetNames) -> String);
    let a = f(black_box(10000), t);
    let b = AssetNames::name_of(black_box(20000), t);
    println!("{} {} {}", a, b, t.entries[0].extra + t.other[0]);
}
