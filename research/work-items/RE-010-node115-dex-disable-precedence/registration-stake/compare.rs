use dex_registry::registry::{AssetRegistration, AssetRegistrationRoute::*, Pdi};

fn main() {
    let mut cases = 0;
    let mut mutants = [0; 4];
    for (route, selector, success) in [(Existing(Pdi(1)), 4, 0x1a2), (PrepareNew, 0, 0x1a2)] {
        for lane in 0..=20 {
            let mut deployer = [0; 20];
            if lane < 20 {
                deployer[lane] = 128;
            }
            let caller = if route == PrepareNew {
                deployer
            } else {
                [7; 20]
            };
            let request = AssetRegistration {
                route,
                caller,
                deployer,
            };
            for tag in 0..=u16::MAX {
                let mut record = std::array::from_fn(|i| i as u8);
                record[..2].copy_from_slice(&tag.to_le_bytes());
                let mut called = None;
                let actual = request.check_registration_stake(|key, arg| {
                    called = Some((*key, arg));
                    record
                });
                let bypass = lane == 20;
                assert_eq!(called, (!bypass).then_some((deployer, selector)));
                let rejected = !bypass && tag != success;
                assert_eq!(actual, if rejected { Err(record) } else { Ok(()) });
                mutants[0] += usize::from(!bypass && caller != deployer);
                mutants[1] += usize::from(!bypass && selector != 0);
                mutants[2] += usize::from(!bypass && lane >= 16);
                mutants[3] += usize::from(rejected && tag as u8 == success as u8);
                cases += 1;
            }
        }
    }
    assert!(mutants.iter().all(|&n| n > 0));
    println!("matched={cases} mutant_differences={mutants:?}");
}
