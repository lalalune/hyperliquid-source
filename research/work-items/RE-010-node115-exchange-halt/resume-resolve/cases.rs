fn main() {
    use std::io::{Read, Write};
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for case in input.chunks_exact(109) {
        let mut coin = String::with_capacity(usize::from(case[6]) + usize::from(case[5]));
        coin.push_str(std::str::from_utf8(&case[7..7 + case[6] as usize]).unwrap());
        let mut ex = ExchangeCh7c0 {
            _pad0: [0; 0x90],
            field_90: [0; 8],
            _pad2: [0; 0x7c0 - 0x98],
            chs: vec![tests::row(i64::MIN, 3), tests::row(0, case[0])],
            field_7d8: [0; 8],
        };
        for (i, row) in ex.chs.iter_mut().enumerate() {
            row.pdi = if i == 0 { 0 } else { case[1] as usize };
            row.schema.name = "a".into();
            row.field_4c8 = (0..6).chain(10000..10006).collect();
            let names = if i == 0 {
                vec!["MAIN".into(), ":X".into(), "a:X".into()]
            } else {
                vec![
                    "a:Y".into(),
                    "a:X".into(),
                    "a:X".into(),
                    "a:X:Y".into(),
                    format!("a:{}", "é".repeat(49)),
                ]
            };
            row.metas = names
                .into_iter()
                .map(|name| ext::AssetMeta { name, _pad: [0; 8] })
                .collect();
        }
        let mut called = false;
        let mut result = [0; 128];
        let payload = resume_coin(
            &mut ex,
            coin,
            [case[2]; 20],
            |_, who, selector| {
                assert_eq!((who, selector), ([case[2]; 20], 4));
                called = true;
                let mut answer = [0; 112];
                answer[..2].copy_from_slice(&case[3..5]);
                answer
            },
            &mut result,
        );
        let mut record = vec![result[0], result[16], result[17], called as u8];
        for row in &ex.chs {
            for key in (0..6).chain(10000..10006) {
                record.push(row.field_4c8.contains(&key) as u8);
            }
        }
        if let Some(name) = payload {
            record.push(1);
            record.extend(name.as_bytes());
        } else {
            record.push(0);
        }
        record.resize(131, 0);
        out.write_all(&record).unwrap();
    }
}
