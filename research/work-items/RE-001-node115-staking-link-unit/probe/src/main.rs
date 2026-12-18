use serde::Deserialize;
#[derive(Deserialize, Debug, PartialEq)]
enum StakingLink {
    Requested { staking_user: [u8; 20] },
    TradingUser { staking_user: [u8; 20] },
    StakingUser { trading_user: [u8; 20] },
}
fn main() {
    let _ = std::hint::black_box(rmp_serde::from_slice::<StakingLink>(std::hint::black_box(
        &[],
    )));
}

#[test]
fn bare_and_map() {
    use rmp_serde::from_slice;
    for (i, name) in ["Requested", "TradingUser", "StakingUser"]
        .iter()
        .enumerate()
    {
        let mut bare = vec![0xa0 + name.len() as u8];
        bare.extend(name.as_bytes());
        for tag in [bare, vec![i as u8]] {
            let err = from_slice::<StakingLink>(&tag).unwrap_err().to_string();
            assert!(
                err.contains("unit variant") && err.contains("struct variant"),
                "{err}"
            );
            // The map path is a probe control. The array type here is a layout witness.
            let mut map = vec![0x81];
            map.extend(&tag);
            map.extend([0x91, 0xdc, 0, 20]);
            map.extend([42; 20]);
            let v = from_slice::<StakingLink>(&map).unwrap();
            assert_eq!(
                v,
                match i {
                    0 => StakingLink::Requested {
                        staking_user: [42; 20]
                    },
                    1 => StakingLink::TradingUser {
                        staking_user: [42; 20]
                    },
                    _ => StakingLink::StakingUser {
                        trading_user: [42; 20]
                    },
                }
            );
            map.pop();
            assert!(from_slice::<StakingLink>(&map).is_err());
        }
    }
    for tag in [&[3][..], &[0xa1, b'x'], &[0xa1], &[]] {
        let err = from_slice::<StakingLink>(tag).unwrap_err().to_string();
        assert!(!err.contains("expected struct variant"));
    }
}
