//! Offline adapter for the indexed creator branch only.
use node115_vault_address_probes::{check_creation_address, CreateVaultRequest, CreatorLookup};

type Row = [u8; 0xd0];
type Key = [u8; 20];

// Both native search loops keep the midpoint on equality and on less-than.
fn search(rows: &[Row], key: &Key) -> (u8, usize) {
    let (mut base, mut size) = (0, rows.len());
    if size == 0 {
        return (1, 0);
    }
    while size > 1 {
        let half = size / 2;
        if &rows[base + half][..20] <= key.as_slice() {
            base += half;
        }
        size -= half;
    }
    let last = &rows[base][..20];
    (
        u8::from(last != key),
        base + usize::from(last < key.as_slice()),
    )
}

fn locate(rows: &[Row], head: usize, len: usize, key: &Key) -> (u8, usize) {
    let first = len.min(rows.len() - head);
    if first < len {
        match rows[0][..20].cmp(key) {
            std::cmp::Ordering::Equal => return (0, first),
            std::cmp::Ordering::Less => {
                let (status, rank) = search(&rows[..len - first], key);
                return (status, first + rank);
            }
            std::cmp::Ordering::Greater => {}
        }
    }
    search(&rows[head..head + first], key)
}

fn main() {
    let request = CreateVaultRequest {
        max_usdc_fee: None,
        name: "v".into(),
        description: String::new(),
        initial_usd: 1,
        nonce: 2,
    };
    let (mut hits, mut misses, mut pivot, mut interior) = (0, 0, 0, 0);
    for cap in 1..=9 {
        for head in 0..cap {
            for len in 0..=cap {
                let mut rows = vec![[0xff; 0xd0]; cap];
                for i in 0..len {
                    let slot = (head + i) % cap;
                    rows[slot][19] = (2 * i + 1) as u8;
                    let mode: u32 = if slot % 2 == 0 { 2 } else { 0x102 };
                    rows[slot][0x18..0x1c].copy_from_slice(&mode.to_le_bytes());
                }
                let modes: Vec<_> = rows
                    .iter()
                    .map(|r| u32::from_le_bytes(r[0x18..0x1c].try_into().unwrap()))
                    .collect();
                for n in 0..=2 * len {
                    let mut creator = [0xff; 20];
                    creator[19] = n as u8;
                    let result = check_creation_address(
                        &creator,
                        &request,
                        |key| {
                            assert_eq!(key, &creator);
                            let (status, index) = locate(&rows, head, len, key);
                            // Odd last bytes are occupied, even bytes are gaps.
                            assert_eq!((status, index), ((1 - n % 2) as u8, n / 2));
                            CreatorLookup::Indexed {
                                status,
                                index,
                                head,
                                len,
                                physical_modes: &modes,
                            }
                        },
                        &[],
                        &[],
                    );
                    if n % 2 == 0 {
                        misses += 1;
                        interior += usize::from(n / 2 < len);
                        assert!(result.is_ok());
                    } else {
                        hits += 1;
                        pivot += usize::from(n / 2 == cap - head);
                        let slot = (head + n / 2) % cap;
                        let tag = if slot % 2 == 0 { 0x81 } else { 0x18 };
                        assert_eq!(result.unwrap_err().tag(), Some(tag));
                    }
                }
            }
        }
    }
    println!(
        "child hits={hits} wrapped_pivot_hits={pivot} misses={misses} in_range_misses={interior}"
    );
}
