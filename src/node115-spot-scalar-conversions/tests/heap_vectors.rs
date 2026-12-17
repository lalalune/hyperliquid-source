//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301):
//! the side-two queue push 0x24b96e0 from its entry, with the grow helper
//! 0x43bbc60 run from its own bytes. Producer and evidence:
//! research/work-items/RE-004-node115-spot-quantity-heap-replay/verify.py.

use node115_spot_scalar_conversions::enqueue_side_two;

const VECTORS: &str = include_str!("heap_vectors.tsv");

struct Pools {
    dates: Vec<u32>,
    words: Vec<u32>,
    accounts: Vec<[u8; 20]>,
    keys: Vec<u64>,
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// Pools from the header comments written by verify.py.
fn pools() -> Pools {
    let field = |prefix: &str| -> Vec<&'static str> {
        VECTORS
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap()
            .split(',')
            .collect()
    };
    Pools {
        dates: field("# dates ").into_iter().map(|t| hex(t) as u32).collect(),
        words: field("# seconds and nanoseconds ")
            .into_iter()
            .map(|t| hex(t) as u32)
            .collect(),
        accounts: field("# accounts ")
            .into_iter()
            .map(|t| std::array::from_fn(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()))
            .collect(),
        keys: field("# keys ").into_iter().map(hex).collect(),
    }
}

/// Five digits per row: date, seconds, nanoseconds, account and key.
fn rows(p: &Pools, codes: &str) -> Vec<[u8; 40]> {
    if codes == "-" {
        return Vec::new();
    }
    codes
        .as_bytes()
        .chunks(5)
        .map(|c| {
            let d: Vec<usize> = c.iter().map(|b| usize::from(b - b'0')).collect();
            let mut row = [0; 40];
            row[..8].copy_from_slice(&p.keys[d[4]].to_le_bytes());
            row[8..12].copy_from_slice(&p.dates[d[0]].to_le_bytes());
            row[12..16].copy_from_slice(&p.words[d[1]].to_le_bytes());
            row[16..20].copy_from_slice(&p.words[d[2]].to_le_bytes());
            row[20..].copy_from_slice(&p.accounts[d[3]]);
            row
        })
        .collect()
}

/// Replays one vector; `Ok` says whether the push grew the buffer.
fn check(p: &Pools, f: &[&str]) -> Result<bool, String> {
    let cap: usize = f[0].parse().unwrap();
    let mut heap = Vec::with_capacity(cap);
    heap.extend(rows(p, f[1]));
    let grows = heap.len() == heap.capacity();
    enqueue_side_two(&mut heap, &rows(p, f[2])[0]);
    if heap != rows(p, f[5]) {
        return Err("rows differ".into());
    }
    if (f[3] == "1") != grows {
        return Err("grow differs".into());
    }
    // std's Vec growth equals the interpreted grow helper: max(2 * cap, 4).
    if heap.capacity().to_string() != f[4] {
        return Err(format!("capacity {}", heap.capacity()));
    }
    Ok(grows)
}

fn data() -> impl Iterator<Item = Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .skip(1)
        .map(|l| l.split('\t').collect())
}

#[test]
fn queue_push_matches_machine_replay() {
    let p = pools();
    let (mut total, mut grown) = (0, 0);
    for (n, f) in data().enumerate() {
        grown += usize::from(check(&p, &f).unwrap_or_else(|e| panic!("vector {n}: {e}\n{f:?}")));
        total += 1;
    }
    assert_eq!((total, grown), (2048, 1039));
}

#[test]
fn corrupted_queues_are_rejected() {
    // Swap two different result rows, or change the capacity when all rows match.
    let p = pools();
    let (mut total, mut rejected) = (0, 0);
    for f in data() {
        let mut f: Vec<String> = f.into_iter().map(str::to_string).collect();
        let codes: Vec<String> = f[5].as_bytes().chunks(5).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
        match (1..codes.len()).find(|&i| codes[i] != codes[0]) {
            Some(i) => {
                let mut swapped = codes.clone();
                swapped.swap(0, i);
                f[5] = swapped.concat();
            }
            None => f[4] = (f[4].parse::<usize>().unwrap() + 1).to_string(),
        }
        let fields: Vec<&str> = f.iter().map(String::as_str).collect();
        rejected += usize::from(check(&p, &fields).is_err());
        total += 1;
    }
    assert_eq!(rejected, total);
}
