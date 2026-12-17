        let mut observed = [0u8; 108];
        let tag: u16 = match admission_row(&ex, &&coin) {
            Ok(row) => {
                observed[2] = ex.chs.iter().position(|r| std::ptr::eq(r, row)).unwrap() as u8;
                observed[3] = row.pdi as u8;
                for expected in 0..2 {
                    observed[4 + expected] = match check_admission_pdi(&ex, &[&coin], expected) {
                        Ok(()) => 0,
                        Err(AdmissionError::DifferentPdi) => 0xf8,
                        Err(AdmissionError::Lookup(e)) => panic!("{e:?}"),
                    };
                }
                0x1a2
            }
            Err(LookupError::MissingCoin(missing)) => {
                assert_eq!(missing, coin);
                observed[6..6 + missing.len()].copy_from_slice(missing.as_bytes());
                0x68
            }
            Err(LookupError::UnknownDex) => 0x156,
            Err(LookupError::TooLong) => 0x158,
            Err(_) => unreachable!(),
        };
        observed[..2].copy_from_slice(&tag.to_le_bytes());
        out.write_all(&observed).unwrap();
