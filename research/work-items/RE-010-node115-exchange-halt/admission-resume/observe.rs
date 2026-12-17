        let mut result = [0; 128];
        let mut charged = [0; 21];
        let selected = &ex.chs[1] as *const _;
        let decision = admitted_resume(&mut ex, coin, caller, |row| {
            assert!(std::ptr::eq(row, selected));
            &schema
        }, |_, who, selector| {
            charged[0] = selector;
            charged[1..].copy_from_slice(&who);
            let mut answer = [0; 112];
            answer[..2].copy_from_slice(&case[3..5]);
            answer
        }, &mut result);
        let early: u16 = match decision {
            Ok(None) => 0,
            Err(HaltAdmissionError::Unauthorized) => 0xf4,
            Err(HaltAdmissionError::Disabled) => 0x178,
            _ => unreachable!(),
        };
        out.write_all(&early.to_le_bytes()).unwrap();
        out.write_all(&charged).unwrap();
        out.write_all(&[result[0], result[16], result[17]]).unwrap();
        for row in &ex.chs {
            for key in (0..6).chain(10000..10006) {
                out.write_all(&[row.field_4c8.contains(&key) as u8]).unwrap();
            }
        }
