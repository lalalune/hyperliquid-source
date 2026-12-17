        let mut permission = 0;
        let mut record = [0u8; 24];
        let owner = [case[2]; 20];
        let mut caller = owner;
        if case[109] < 20 {
            caller[case[109] as usize] ^= 1;
        }
        let decision = admit_halt(&ex, &coin, caller, |row| {
            assert!(std::ptr::eq(row, &ex.chs[1]));
            record[2] = 1;
            owner
        }, |row, who, selector| {
            assert!(std::ptr::eq(row, &ex.chs[1]));
            assert_eq!(who, &caller);
            permission = selector;
            case[110] != 0
        });
        record[3] = permission;
        let tag: u16 = match decision {
            Ok(charged) => {
                record[4..].copy_from_slice(&charged);
                0x1a2
            }
            Err(HaltAdmissionError::Disabled) => 0x178,
            Err(HaltAdmissionError::Unauthorized) => 0xf4,
            Err(HaltAdmissionError::Validation(e)) => match e {
                AdmissionError::DifferentPdi => 0xf8,
                AdmissionError::Lookup(LookupError::MissingCoin(_)) => 0x68,
                AdmissionError::Lookup(LookupError::UnknownDex) => 0x156,
                AdmissionError::Lookup(LookupError::TooLong) => 0x158,
                _ => unreachable!(),
            },
        };
        record[..2].copy_from_slice(&tag.to_le_bytes());
        out.write_all(&record).unwrap();
