// MIT. Independent reconstruction for Linux x86-64 node #115.
type Address = [u8; 20];

fn prefix() -> Address {
    let mut bytes = [0; 20];
    bytes[0] = 0x20;
    bytes
}

#[no_mangle]
pub fn is_system_address(address: &Address) -> bool {
    if *address == [0x22; 20] {
        return true;
    }
    // Populate the upper endpoint first. Keep the lower index explicit.
    let mut range = [0; 20]..prefix();
    range.end[12..].copy_from_slice(&99_999u64.to_be_bytes());
    range.start[0] = 0x20;
    range.start[12..].copy_from_slice(&0u64.to_be_bytes());
    range.contains(address)
}

#[test]
fn numeric_oracle() {
    let check = |a: Address| {
        let low = u128::from_be_bytes(a[4..].try_into().unwrap());
        let token = a[..4] == [32, 0, 0, 0] && low < 99_999;
        assert_eq!(is_system_address(&a), token || a.iter().all(|&b| b == 34), "{a:?}");
    };
    for i in [0u128, 1, 99_998, 99_999, 100_000, u64::MAX as u128, u128::MAX] {
        let mut a = prefix();
        a[4..].copy_from_slice(&i.to_be_bytes());
        check(a);
    }
    for base in [prefix(), [34; 20]] {
        for pos in 0..20 {
            for byte in 0..=255 {
                let mut a = base;
                a[pos] = byte;
                check(a);
            }
        }
    }
}
