use node115_certificate_caller::{TimeoutRow, count_timeout_bytes};

fn main() {
    let values = [
        0u64,
        250,
        251,
        65535,
        65536,
        4294967295,
        4294967296,
        u64::MAX,
    ];
    let mut cases = 0;
    for (index, &value) in values.iter().enumerate() {
        let mut sig = [255; 65];
        let mut stores = vec![1u64, 20];
        // Total widths from 5822b90, split after the marker store.
        for j in 0..9 {
            let k = (index + j) % 8;
            if j > 0 {
                sig[8 * j - 8..8 * j].copy_from_slice(&values[k].to_le_bytes());
            }
            stores.push(1);
            if k >= 2 {
                stores.push([2, 4, 8][k / 2 - 1]);
            }
        }
        stores.push(1);
        let row = TimeoutRow {
            key: [0; 20],
            value,
            signature: sig,
        };
        let total: u64 = stores.iter().sum();
        for room in 0..=total + 1 {
            let initial = u64::MAX - room;
            let mut actual = initial;
            let ok = count_timeout_bytes(&mut actual, std::slice::from_ref(&row));
            let mut offset = 0;
            for &delta in &stores {
                if offset + delta > room {
                    break;
                }
                offset += delta;
            }
            assert_eq!((actual - initial, ok.is_some()), (offset, room >= total));
            cases += 1;
        }
    }
    let zero = TimeoutRow {
        key: [0; 20],
        value: 0,
        signature: [0; 65],
    };
    for (count, width) in [(0, 1), (250, 1), (251, 3), (65535, 3), (65536, 5)] {
        let mut actual = 0;
        count_timeout_bytes(&mut actual, &vec![zero.clone(); count]).unwrap();
        assert_eq!(actual, width + 30 * count as u64);
    }
    println!("{cases} counter boundaries and five prefix cases passed");
}
