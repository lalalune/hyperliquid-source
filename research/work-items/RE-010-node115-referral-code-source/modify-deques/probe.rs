use referral::{
    index::{
        insert::{modify_with_buffers, ModifyOutcome::*},
        vacant::Copies,
    },
    volume::SnapshotError,
    Status,
};
use std::collections::BTreeMap;
fn main() {
    let mut m = BTreeMap::new();
    let mut h = [0; 312];
    h[256] = 8;
    h[288] = 8;
    for i in 0..=64u64 {
        let user = [(37 * i % 67) as u8; 20];
        let code = match i {
            0 => String::new(),
            1 => "é".repeat(50),
            _ => format!("k{:02}", 53 * i % 67),
        };
        let copies = Copies {
            key: 1000 + 256 * i,
            value: 1128 + 256 * i,
        };
        let q = u64::MAX - i;
        let mut write = |h: &mut [u8], u, c: &str, ids| {
            modify_with_buffers(h, u, c, q, &mut m, ids, [Some(16), Some(24)])
        };
        assert_eq!(
            write(&mut [], user, &"x".repeat(101), copies),
            Ok(Complete(Status::CodeTooLong))
        );
        if i > 0 {
            assert_eq!(write(&mut h, [0; 20], &code, copies), Ok(ExistingReferrer));
            if i < 64 {
                assert_eq!(
                    write(&mut h, user, "", copies),
                    Ok(Complete(Status::CodeTaken))
                );
            }
            if i < 64 {
                assert_eq!(
                    write(
                        &mut h,
                        user,
                        &code,
                        Copies {
                            key: 16,
                            value: 555
                        }
                    ),
                    Err(SnapshotError::InvalidLayout)
                );
            }
        }
        let result = write(&mut h, user, &code, copies);
        if i == 64 {
            assert_eq!(result, Ok(NeedsStorageOrTree));
            break;
        }
        assert_eq!(result, Ok(Complete(Status::Accepted)));
        assert_eq!(m.len(), 2 + 2 * i as usize);
        for b in h[248..]
            .iter()
            .chain(&m[&16])
            .chain(&m[&24])
            .chain(m.iter().filter(|(id, _)| **id >= 1000).flat_map(|(_, v)| v))
        {
            print!("{b:02x}");
        }
        println!();
    }
}
