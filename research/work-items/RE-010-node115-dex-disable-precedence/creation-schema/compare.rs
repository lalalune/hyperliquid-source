use dex_registry::{
    registry::{CreationInputs, CreationNames, DexRegistry, PreparedRegistration, RegistryError},
    schema::{DexMetadata, WireMode},
};
fn main() {
    let mut reg = DexRegistry::new();
    reg.register_main(
        DexMetadata::Main {
            asset_to_recent_oi: vec![],
            override_max_oi_per_second: vec![],
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        },
        (),
    )
    .unwrap();
    for seed in 0..=255u8 {
        let owner = std::array::from_fn(|i| seed.wrapping_add(i as u8));
        let registration = reg.route_asset_registration("xyz", 0, &owner).unwrap();
        for updater in [None, Some(owner), Some([0; 20]), Some(owner.map(|b| !b))] {
            for perp_count in [0, 1, 2, 1999] {
                let row = reg.prepare_registration(&registration, "xyz", || {
                    (
                        CreationInputs {
                            perp_count,
                            full_name: "éx",
                            collateral: 1,
                            asset_count: 2,
                            flag_4d: 0,
                            exchange_b9a: 0,
                            supported_collateral: &[1],
                        },
                        CreationNames {
                            rows_68: &[],
                            rows_38: &[],
                        },
                        updater,
                    )
                });
                match row {
                    Err(RegistryError::RegistryLengthMismatch) => println!("length"),
                    Ok(PreparedRegistration::New {
                        pdi,
                        collateral,
                        schema,
                    }) => {
                        let mut bytes = vec![];
                        schema.encode_msgpack(WireMode::Array, &mut bytes);
                        print!("{} {} ", pdi.0, collateral);
                        for b in bytes {
                            print!("{b:02x}");
                        }
                        println!();
                    }
                    x => panic!("{x:?}"),
                }
            }
        }
    }
}
