use asset::Assets;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};

fn main() {
    let mut marks = [[0; 96]; 35];
    let mut assets = [[0; 32]; 35];
    let mut regions = BTreeMap::new();
    for i in 0..35 {
        marks[i][32..40].copy_from_slice(&[400000u64, 600000][i % 2].to_le_bytes());
        assets[i][8] = 7 + i as u8;
        assets[i][16] = 1;
        regions.insert(7 + i as u64, vec![65 + i as u8]);
    }
    let mut grouped_marks = marks;
    for m in &mut grouped_marks {
        m[32..40].copy_from_slice(&900000u64.to_le_bytes());
    }
    let assets = Assets {
        group: 1,
        rows: &assets,
        regions: &regions,
    };
    let mut slot = [0; 40];
    slot[32] = 3;

    let mut leaf = vec![0u8; 0x228];
    leaf[0x1c2] = 1;
    leaf[24] = 3;
    let tree =
        node115_margin_tree_range::Tree::validate(1, 0, BTreeMap::from([(1, leaf)])).unwrap();
    let trees = BTreeMap::from([((1, 0), tree)]);
    let mut globals = [[1, 9, 0, 1]; 50];
    globals[48] = [1 << 63, 1, 0, 1];
    let tiers = Snapshot {
        globals: Some(&globals),
        metadata: Metadata::Tree(&BTreeMap::new()),
        allocations: &BTreeMap::from([(9, vec![slot])]),
        trees: &trees,
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut word = || fields.next().unwrap().parse::<u64>().unwrap();

        let mode = word();
        let words: [u64; 10] = std::array::from_fn(|_| word());
        let _previous_quantity = word();
        let mut raw = fields.map(|s| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        });
        let _desc = raw.next().unwrap();
        let indirect = raw.next().unwrap();
        let slots = raw.next().unwrap();
        let flat: Vec<[u8; 72]> = slots
            .chunks_exact(72)
            .map(|s| s.try_into().unwrap())
            .collect();
        let nodes = raw
            .enumerate()
            .map(|(i, v)| (1024 * (1 + i as u64), v))
            .collect();
        let address = [0x53; 20];
        let mut hit = [0u8; 152];
        for (i, w) in words.iter().enumerate() {
            hit[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        hit[128..148].copy_from_slice(&address);
        let mut decoy = hit;
        decoy[147] ^= 1;
        decoy[72] ^= 64;
        let entries = [&decoy, &hit].map(|row| lookup_response::Entry {
            row,
            slots: &flat,
            nodes: &nodes,
        });
        use clearinghouse_query::{House, Stop};
        use node115_info_request_value::InfoRequest;
        let hundred = "é".repeat(50);
        let above = format!("{hundred}x");
        let houses = [
            None,
            Some("abc"),
            Some(&hundred[..]),
            Some("abc"),
            Some("spot"),
        ];
        let views: Vec<_> = houses
            .iter()
            .enumerate()
            .map(|(i, name)| House {
                name: *name,
                marks: &marks,
                assets: &assets,
                tiers: &tiers,
                owner: lookup_response::Owner {
                    accounts: &entries[..if i == 0 || i == 3 { 1 } else { 2 }],
                    reserves: &[],
                    cap: 4,
                },
            })
            .collect();
        let dex = match mode {
            0 => "abc",
            1 => &hundred,
            2 => "",
            3 => "ABC",
            4 => &above,
            5 => "",
            6 => "spot",
            7 => "ab",
            8 => "abc",
            9 => "abc",
            10 => "abc",
            _ => unreachable!(),
        };
        let request = if mode == 8 {
            InfoRequest::Meta { dex }
        } else {
            InfoRequest::ClearinghouseState {
                user: if mode == 10 { [0x51; 20] } else { address },
                dex,
            }
        };
        let result = clearinghouse_query::query(
            &request,
            if mode == 5 || mode == 9 { &[] } else { &views },
            &indirect,
            &[&[], &grouped_marks],
            &|key, _| if key % 2 == 0 { 500000 } else { 250000 },
            |_, _, _| -700000,
            |e| {
                if matches!(
                    e,
                    lookup_response::Event::Account | lookup_response::Event::Reserve
                ) {
                    print!("{e:?} ");
                }
            },
        );
        match result {
            None => println!("Other"),
            Some(Err(Stop::Response(e))) => println!("{e:?}"),
            Some(Err(e)) => println!("{e:?}"),
            Some(Ok(result)) => {
                let batch = result.positions;
                let time = result.milliseconds;
                print!("{:?} ", result.values.map(f64::to_bits));
                print!("{time} {}", batch.capacity);
                for g in batch.rows {
                    let r = g.response;
                    print!(
                        " {}:{}:{}:{}:{}:{}:{}:{}",
                        r.asset.name[0],
                        r.numbers.tag,
                        r.numbers.divisor,
                        r.numbers.values[0].to_bits(),
                        r.numbers.values[1].to_bits(),
                        r.numbers.values[2].to_bits(),
                        r.range,
                        g.candidate.map_or(0, f64::to_bits)
                    );
                }
                println!();
            }
        }
    }
}
