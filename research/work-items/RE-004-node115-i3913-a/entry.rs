// Offline model of #115 referrer entry selection. Stop before either collection.
use std::io::{self, BufRead};

type User = [u8; 20];
struct Node {
    keys: Vec<User>,
    edges: Vec<usize>,
}

enum Index {
    Ring {
        slots: Vec<Option<User>>,
        head: usize,
        len: usize,
    },
    Tree {
        nodes: Vec<Node>,
        len: usize,
    },
}

impl Index {
    fn entry(&self, user: &User) -> String {
        match self {
            Index::Ring { slots, head, len } => {
                let mut lo = 0;
                let mut hi = *len;
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let key = slots[(head + mid) % slots.len()].as_ref().unwrap();
                    match key.cmp(user) {
                        std::cmp::Ordering::Equal => return format!("occupied ring {mid}"),
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                    }
                }
                if *len >= 64 {
                    "promote".into()
                } else {
                    format!("vacant ring {lo}")
                }
            }
            Index::Tree { nodes, len } => {
                if *len < 32 {
                    return "compact".into();
                }
                let mut id = 0;
                loop {
                    let node = &nodes[id];
                    let i = node.keys.partition_point(|key| key < user);
                    if node.keys.get(i) == Some(user) {
                        return format!("occupied tree {id} {i}");
                    }
                    if node.edges.is_empty() {
                        return format!("vacant tree {id} {i}");
                    }
                    id = node.edges[i];
                }
            }
        }
    }
}

fn key(s: &str) -> User {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

// Read physical slot order or a root followed by its leaves.
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_ascii_whitespace();
        let user = key(words.next().unwrap());
        let map = match words.next().unwrap() {
            "ring" => {
                let head = words.next().unwrap().parse().unwrap();
                let slots: Vec<_> = words.map(|s| (s != "-").then(|| key(s))).collect();
                let len = slots.iter().flatten().count();
                Index::Ring { slots, head, len }
            }
            "tree" => {
                let mut nodes: Vec<_> = words
                    .map(|s| Node {
                        keys: s.split(',').map(key).collect(),
                        edges: vec![],
                    })
                    .collect();
                nodes[0].edges = (1..nodes.len()).collect();
                let len = nodes.iter().map(|n| n.keys.len()).sum();
                Index::Tree { nodes, len }
            }
            _ => panic!("bad fixture"),
        };
        println!("{}", map.entry(&user));
    }
}
