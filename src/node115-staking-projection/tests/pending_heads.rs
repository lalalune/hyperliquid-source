use node115_staking_projection::profiles::vote::store::{pending_votes, InvalidStore};
use std::cell::RefCell;

fn header(cap: u64, addr: u64, head: u64, len: u64) -> Vec<u8> {
    [cap, addr, head, len]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect()
}

// Make the address of each singleton voter set identify its physical row.
fn trace(epoch: bool, cap: u64, head: u64, len: u64) -> Result<Vec<u64>, InvalidStore> {
    let mut epochs = vec![];
    let mut pairs = vec![];
    for i in 0..cap {
        epochs.extend(i.to_le_bytes());
        epochs.extend(if epoch {
            header(1, 10 + i, 0, 1)
        } else {
            header(cap, 2, head, len)
        });
        epochs.extend(1u64.to_le_bytes());
        pairs.extend(header(1, 100 + i, 0, 1));
        pairs.extend([0; 32]);
    }
    let outer = if epoch {
        header(cap, 1, head, len)
    } else {
        header(1, 1, 0, 1)
    };
    let seen = RefCell::new(vec![]);
    let count = pending_votes(&outer, &[7; 32], |addr| match addr {
        1 => Some(&epochs),
        2 => Some(&pairs),
        10..=17 => {
            let start = (addr as usize - 10) * 64;
            pairs.get(start..start + 64)
        }
        100..=107 => {
            seen.borrow_mut().push(addr - 100);
            Some(&[7; 32])
        }
        _ => None,
    })?;
    assert_eq!(count, len);
    Ok(seen.into_inner())
}

#[test]
fn pending_ring_spans() {
    for epoch in [true, false] {
        for cap in 1..=8 {
            for head in 0..2 * cap {
                for len in 0..=cap {
                    let got = trace(epoch, cap, head, len);
                    let want = (head..head + len).map(|i| i % cap).collect();
                    assert_eq!(
                        got,
                        Ok(want),
                        "epoch={epoch} cap={cap} head={head} len={len}"
                    );
                }
            }
            assert_eq!(trace(epoch, cap, 2 * cap, 1), Err(InvalidStore));
            assert_eq!(trace(epoch, cap, cap, cap + 1), Err(InvalidStore));
        }
    }
}
