use node115_fees::{perp_summary::PerpSummary, vlm::VolumeMap};
fn put(b: &mut [u8], i: usize, x: u64) {
    b[i..i + 8].copy_from_slice(&x.to_le_bytes());
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut header = [0; 72];
    put(&mut header, 16, 1);
    let mut dex = [0; 0x510];
    put(&mut dex, 0x150, 2);
    put(&mut dex, 0x158, 1);
    let mut user = [0; 152];
    for i in [0, 8, 24] {
        put(&mut user, i, 1);
    }
    let map = VolumeMap {
        header: &header,
        rows: &[user],
        index_storage: &[],
    };
    let mut counts = [0; 2];
    let mut mutations = 0;
    for line in
        std::fs::read_to_string("research/work-items/vaults-base-conversion-115/amount-grid.tsv")
            .unwrap()
            .lines()
    {
        let f: Vec<_> = line.split('\t').collect();
        if f[1] != "1" {
            continue;
        }
        let number = |i: usize| f[i].parse::<i64>().unwrap() as u64;
        let mut price = [0; 96];
        put(&mut price, 32, u64::from_str_radix(&f[3][2..], 16).unwrap());
        let mut ring = [0; 72];
        put(&mut ring, 8, number(2) | (number(5) << 32));
        put(&mut ring, 16, number(6));
        put(&mut ring, 24, number(4));
        let run = |data: &[u8]| {
            let resolve = |p| match p {
                1 => Some(data),
                2 => Some(&price[..]),
                _ => None,
            };
            PerpSummary {
                dex: &dex,
                users: &map,
                resolve: &resolve,
            }
            .amount(&[0; 20])
        };
        let actual = std::panic::catch_unwind(|| run(&ring)).ok();
        let expected = match f[8] {
            "ok" => Some(f[9].split(',').nth(1).unwrap().parse::<i64>().unwrap()),
            "panic-unwrap" => None,
            _ => unreachable!(),
        };
        assert_eq!(actual, expected, "{}", line);
        counts[actual.is_none() as usize] += 1;
        if actual.is_some() {
            ring[8..12].fill(0);
            mutations += usize::from(Some(run(&ring)) != expected);
        }
        println!("{} {:?} {:?}", f[0], actual, expected);
    }
    assert_eq!(counts, [185, 95]);
    assert!(mutations > 0);
    println!(
        "returns {} traps {} tag-clear differences {}",
        counts[0], counts[1], mutations
    );
}
