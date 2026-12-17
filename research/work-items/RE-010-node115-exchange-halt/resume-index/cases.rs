fn main() {
    use std::io::BufRead;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let values: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let [pdi, count, hit, state, guard] = values[..] else {
            panic!()
        };
        let mut ex = ExchangeCh7c0 {
            _pad0: [0; 0x90],
            field_90: [0; 8],
            _pad2: [0; 0x7c0 - 0x98],
            chs: vec![tests::row(i64::MIN, 3), tests::row(0, state as u8)],
            field_7d8: [0; 8],
        };
        ex.chs[0].pdi = pdi;
        ex.chs[0].metas = (0..count)
            .map(|i| ext::AssetMeta {
                name: if i == hit { "X".into() } else { String::new() },
                _pad: [0; 8],
            })
            .collect();
        let mut called = false;
        let mut out = [0; 128];
        let result = catch_unwind(AssertUnwindSafe(|| {
            resume_coin(
                &mut ex,
                "X".into(),
                [guard as u8; 20],
                |_, _, selector| {
                    assert_eq!(selector, 4);
                    called = true;
                    let mut reply = [0; 112];
                    reply[..2].copy_from_slice(
                        &(if guard == 1 { 0x11au16 } else { 0x1a2 }).to_le_bytes(),
                    );
                    reply
                },
                &mut out,
            )
        }));
        let outcome = match result {
            Ok(payload) => {
                if let Some(name) = payload {
                    assert_eq!(name, "X");
                }
                format!("{}-{}", out[0], u16::from_le_bytes([out[16], out[17]]))
            }
            Err(e) => {
                let msg = e
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| e.downcast_ref::<&str>().copied())
                    .unwrap();
                if msg.contains("multiply with overflow") {
                    "mul"
                } else if msg.contains("add with overflow") {
                    "add"
                } else if msg.contains("UnknownPdi") {
                    "row"
                } else {
                    std::panic::resume_unwind(e)
                }
                .into()
            }
        };
        println!(
            "{outcome} {} {} {}",
            called as u8,
            ex.chs[0].field_4c8.contains(&9999) as u8,
            ex.chs[1].field_4c8.contains(&10000) as u8
        );
    }
}
