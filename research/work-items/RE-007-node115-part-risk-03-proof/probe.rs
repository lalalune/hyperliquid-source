use node115_borrow_lend_content_assembly::{MapKey, Stop, Value, assemble_content_map};

fn main() {
    for tag in 1..=4 {
        let mut cases = (0..=255).collect::<Vec<u64>>();
        match tag {
            2 => cases.push(u16::MAX.into()),
            3 => cases.push(u32::MAX.into()),
            4 => cases.extend([256, 1 << 32, (1 << 32) + 1, 1 << 63, u64::MAX]),
            _ => {}
        }
        for n in cases {
            let key = match tag {
                1 => MapKey::U8(n as u8),
                2 => MapKey::U16(n as u16),
                3 => MapKey::U32(n as u32),
                4 => MapKey::U64(n),
                _ => unreachable!(),
            };
            match assemble_content_map([(key, Value::UnclosedValue)]) {
                Err(Stop::BeforeValueDecoder(field)) => println!("{tag} {n} {}", field.name()),
                Err(Stop::InvalidFieldIndex(i)) => println!("{tag} {n} index={i}"),
                Err(Stop::InvalidFieldType) => println!("{tag} {n} type"),
                other => panic!("{other:?}"),
            }
        }
    }
}
