// Independent #115 projection. Input fields are little-endian and unaligned.
/// # Safety
/// Supply readable 176-byte tx and 48-byte info buffers with tag in 0..=7.
#[no_mangle]
pub unsafe fn price(tx: *const u8, info: *const u8) -> u128 {
    let tag = tx.cast::<u64>().read_unaligned();
    let offset = match tag {
        3 => 0x40,
        0 | 1 => 0x90,
        _ => 0x50,
    };
    let max = tx.add(offset).cast::<u128>().read_unaligned();
    if info.add(32).cast::<u32>().read_unaligned() != 1 {
        return max;
    }
    let base = info.add(40).cast::<u64>().read_unaligned() as u128;
    let Some(room) = max.checked_sub(base) else {
        return base;
    };
    let tip = match tag {
        3 | 4 => room,
        _ => room.min(tx.add(offset + 16).cast::<u128>().read_unaligned()),
    };
    tip + base
}

#[test]
fn boundaries() {
    let mut count = 0;
    for (tag, offset) in [0u64, 1, 2, 3, 4, 5, 6, 7]
        .into_iter()
        .zip([144, 144, 80, 64, 80, 80, 80, 80])
    {
        for base in [None, Some(0u64), Some(9), Some(u64::MAX)] {
            for cap in [0, 8, 9, 10, 1u128 << 64, u128::MAX] {
                for priority in [0u128, 1, 20, u128::MAX] {
                    let mut tx = [0xab; 176];
                    let mut info = [0; 48];
                    tx[..8].copy_from_slice(&tag.to_le_bytes());
                    tx[offset..offset + 16].copy_from_slice(&cap.to_le_bytes());
                    tx[offset + 16..offset + 32].copy_from_slice(&priority.to_le_bytes());
                    if let Some(b) = base {
                        info[32] = 1;
                        info[40..].copy_from_slice(&b.to_le_bytes());
                    }
                    let expected = match base.map(u128::from) {
                        None => cap,
                        Some(b) if tag == 3 || tag == 4 => cap.max(b),
                        Some(b) => b.saturating_add(priority).min(cap).max(b),
                    };
                    assert_eq!(unsafe { price(tx.as_ptr(), info.as_ptr()) }, expected);
                    count += 1;
                }
            }
        }
    }
    println!("fee boundary cases {count}");
}
