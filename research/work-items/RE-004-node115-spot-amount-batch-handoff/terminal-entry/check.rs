use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [
            i,
            pair,
            npairs,
            base,
            quote,
            ntokens,
            x,
            y,
            side,
            id,
            a,
            t,
            p,
            b,
            c,
            stamp,
            flags,
            key,
        ] = v[..]
        else {
            panic!()
        };
        let pairs = vec![[base, quote]; npairs as usize];
        let tokens = (0..ntokens)
            .map(|j| Decimals {
                field_48: if j == base { x as u8 } else { 0x66 },
                field_49: if j == quote { y as u8 } else { 0x77 },
            })
            .collect::<Vec<_>>();
        let links = AssetLinks {
            token: (side < 2).then_some([base, id]),
            sides: Some(if side == 1 {
                [id, base ^ 1, base]
            } else {
                [id, base, base ^ 1]
            }),
        };
        let mut rows = [[0; 648]; 1];
        let (b, c) = if i >= 2 {
            rows[0][608..616].copy_from_slice(&1u64.to_le_bytes());
            rows[0][616..624].copy_from_slice(&1u64.to_le_bytes());
            (b - 1, c - 1)
        } else {
            (b, c)
        };
        let mut value = [0; 104];
        for (dst, word) in
            value
                .chunks_exact_mut(8)
                .zip([pair, a, t, p, flags, stamp, b, c, u64::MAX])
        {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        value[84..].copy_from_slice(&std::array::from_fn::<_, 20, _>(|j| (j + 11) as u8));
        let mut store = if i % 2 == 0 {
            SideTwoStore::Tree([(key, value)].into())
        } else {
            SideTwoStore::Ring([(key, value)].into())
        };
        let event = SideTwoEvent {
            key,
            account: [91; 20],
            tag: if i >= 2 { 418 } else { 200 },
            word: 0,
            rows: if i >= 2 { &rows } else { &[] },
        };
        let mut heap = vec![];
        let answer = store.process_quantities(
            event,
            &pairs,
            &tokens,
            links,
            [[0; 12], [3; 12], [7; 12]],
            &mut heap,
        );
        assert_eq!(store.selected(key).is_some(), !heap.is_empty());
        match answer {
            Err(e) => println!("{e:?}"),
            Ok((_, QuantityContinuation::Queued, None)) => println!("queue"),
            Ok((
                _,
                QuantityContinuation::TreeRemoval(Err(212))
                | QuantityContinuation::RingRemoval(Err(212)),
                None,
            )) => println!("absent"),
            Ok((
                _,
                QuantityContinuation::TreeRemoval(Ok(r)) | QuantityContinuation::RingRemoval(Ok(r)),
                Some(entry),
            )) => {
                assert!(r.cleanup_account);
                assert_eq!(r.value[72..84], [7; 12]);
                let mut slot = [0xa5; 712];
                entry.write_fields(&mut slot);
                print!("{} ", entry.asset);
                for byte in slot {
                    print!("{byte:02x}");
                }
                println!();
            }
            other => panic!("{other:?}"),
        }
    }
}
