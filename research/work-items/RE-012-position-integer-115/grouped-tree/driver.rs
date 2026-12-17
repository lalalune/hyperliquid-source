use node115_margin_tree_range::Tree;

// Six-way balanced tree. Rows arrive in logical order.
fn build(nodes: &mut BTreeMap<u64, Vec<u8>>, id: u64, height: u64, rows: &[[u8; 40]]) {
    let mut node = vec![0; 0x228];
    node[0x160..0x168].copy_from_slice(&(id / 6).to_le_bytes());
    node[0x1c0] = (id % 6) as u8;
    node[0x1c2] = 5;
    let step = (rows.len() + 1) / 6;
    for i in 0..6 {
        if height > 0 {
            let child = id * 6 + i as u64;
            let at = 0x1c8 + i * 8;
            node[at..at + 8].copy_from_slice(&child.to_le_bytes());
            build(
                nodes,
                child,
                height - 1,
                &rows[i * step..(i + 1) * step - 1],
            );
        }
        if i < 5 {
            let row = &rows[(i + 1) * step - 1];
            let at = 0x168 + 8 * i;
            node[at..at + 8].copy_from_slice(&row[..8]);
            node[32 * i..32 * i + 32].copy_from_slice(&row[8..]);
        }
    }
    nodes.insert(id, node);
}
use asset::Assets;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};

fn main() {
    let regions = BTreeMap::from([(7, vec![65, 0, 90])]);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let raw = fields.next().unwrap();
        let mut position = [0; 60];
        for (i, b) in position.iter_mut().enumerate() {
            *b = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap();
        }
        let mut read = || fields.next().unwrap().parse::<u64>().unwrap();
        let key = read();
        let mut marks = [[0; 96]; 2];
        marks[1][32..40].copy_from_slice(&read().to_le_bytes());
        let mut rows = [[0; 32]; 2];
        rows[1][29] = read() as u8;
        rows[1][16] = 3;
        rows[1][8] = 7;
        let assets = Assets {
            group: read(),
            rows: &rows[..read() as usize],
            regions: &regions,
        };
        let height = read();
        let count = read();
        let len = read();
        let mut slots = vec![[0; 40]; count as usize];
        for row in &mut slots {
            row[..8].copy_from_slice(&read().to_le_bytes());
            row[24..32].copy_from_slice(&read().to_le_bytes());
            row[32] = read() as u8;
        }
        let mut globals = [[0; 4]; 50];
        let root = u64::from(count != 0);
        let mut nodes = BTreeMap::new();
        if root != 0 {
            build(&mut nodes, root, height, &slots);
        }
        let tree = Tree::validate(root, height as usize, nodes).unwrap();
        globals[49] = [1 << 63, root, height, len];
        let mut payload = [0; 8];
        payload[3..7].copy_from_slice(&globals[49]);
        let tiers = Snapshot {
            globals: Some(&globals),
            metadata: Metadata::Tree(&BTreeMap::from([(50, payload)])),
            allocations: &BTreeMap::new(),
            trees: &BTreeMap::from([((root, height), tree)]),
        };
        match grouped::grouped(
            &position,
            key,
            &[&[], &marks],
            -700000,
            500000,
            &assets,
            &tiers,
        ) {
            Ok(None) => println!("empty"),
            Err(e) => println!("{e:?}"),
            Ok(Some(g)) => {
                let r = g.response;
                let n = r.numbers;
                let mut words = vec![
                    n.entry_price.map(f64::to_bits),
                    Some(n.tag as u64),
                    Some(n.divisor as u64),
                ];
                words.extend(n.values.map(|x| Some(x.to_bits())));
                println!(
                    "{:?} {words:?} {:?} {} {}",
                    g.candidate.map(f64::to_bits),
                    r.asset.name,
                    r.asset.decimals,
                    r.range
                );
            }
        }
    }
}
