// Offline driver for the reconstructed crate. Output one tag per test input.
use node115_vault_address_probes::{
    check_creation_address, CreateVaultRequest, CreatorLookup::Indexed,
};

fn main() {
    let request = CreateVaultRequest {
        max_usdc_fee: None,
        name: "v".into(),
        description: String::new(),
        initial_usd: 1,
        nonce: 2,
    };
    let modes = [2, 0x102, 0, 2, u32::MAX];
    let key = [
        0x91, 0x37, 0x8d, 0x26, 0x49, 0xbe, 0x14, 0x4c, 0x8a, 0xbf, 0xa4, 0xd4, 0xb7, 0x62, 0x6d,
        0x54, 0x13, 0xce, 0xb4, 0x5e,
    ];
    for head in 0..5 {
        for len in 0..=5 {
            for index in [0, 1, 2, 3, 4, 5, usize::MAX] {
                for status in [0, 1, 2, 255] {
                    for hit in 0..3 {
                        let dex = [key];
                        let spot = [key];
                        let result = check_creation_address(
                            &[0; 20],
                            &request,
                            |_| Indexed {
                                status,
                                index,
                                head,
                                len,
                                physical_modes: &modes,
                            },
                            &[&[], &dex[..usize::from(hit == 1)]],
                            &spot[..usize::from(hit == 2)],
                        );
                        let tag = match result {
                            Ok(address) => {
                                assert_eq!(address, key);
                                0
                            }
                            Err(e) => e.tag().unwrap(),
                        };
                        println!("{head} {len} {index} {status} {hit} {tag}");
                    }
                }
            }
        }
    }
}
