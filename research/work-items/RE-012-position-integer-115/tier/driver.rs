use node115_margin_range::Ring;
use node115_margin_tree_range::{Tree, INTERNAL_BYTES, LEAF_BYTES};
use std::io::{stdin, BufRead};
use tier::{response_byte, Table};
fn node(parent: u64, index: u16, rows: &[(u64, u8)], children: &[u64]) -> Vec<u8> {
    let mut b = vec![
        0xa5;
        if children.is_empty() {
            LEAF_BYTES
        } else {
            INTERNAL_BYTES
        }
    ];
    b[0x160..0x168].copy_from_slice(&parent.to_le_bytes());
    b[0x1c0..0x1c2].copy_from_slice(&index.to_le_bytes());
    b[0x1c2..0x1c4].copy_from_slice(&(rows.len() as u16).to_le_bytes());
    for (i, (key, v)) in rows.iter().enumerate() {
        let k = 0x168 + 8 * i;
        b[k..k + 8].copy_from_slice(&key.to_le_bytes());
        b[32 * i + 24] = *v;
    }
    for (i, c) in children.iter().enumerate() {
        let k = 0x1c8 + 8 * i;
        b[k..k + 8].copy_from_slice(&c.to_le_bytes());
    }
    b
}
fn main() {
    for line in stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut mark = [0; 96];
        mark[32..40].copy_from_slice(&it.next().unwrap().to_le_bytes());
        let p = selection::select(
            selection::View::Direct(&[mark]),
            0,
            it.next().unwrap() as i64,
            0,
        )
        .unwrap();
        let kind = it.next().unwrap();
        let mut rows = vec![];
        while let Some(k) = it.next() {
            rows.push((k, it.next().unwrap() as u8));
        }
        let result = if kind == 0 {
            let tree = if rows.is_empty() {
                Tree::validate(0, 0, Default::default())
            } else {
                Tree::validate(
                    1,
                    1,
                    [
                        (1, node(0, 0, &rows[5..6], &[2, 3])),
                        (2, node(1, 0, &rows[..5], &[])),
                        (3, node(1, 1, &rows[6..], &[])),
                    ]
                    .into(),
                )
            }
            .unwrap();
            response_byte(&p, Table::Tree(&tree))
        } else {
            let mut backing = vec![[0xa5; 40]; rows.len() + 2];
            let h = (kind as usize - 1) % backing.len();
            for (i, (key, v)) in rows.iter().enumerate() {
                let j = (h + i) % backing.len();
                backing[j][..8].copy_from_slice(&key.to_le_bytes());
                backing[j][32] = *v;
            }
            response_byte(&p, Table::Flat(Ring::new(&backing, h, rows.len()).unwrap()))
        };
        println!("{}", result.map_or(-1, i32::from));
    }
}
