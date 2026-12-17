        if let Some(ref owner) = payload {
            let pointer = usize::from_le_bytes(result[32..40].try_into().unwrap());
            assert_eq!(pointer, owner.as_ptr().addr());
            if owner.is_empty() {
                assert_eq!(pointer, 1);
            } else {
                assert_ne!(pointer, input_address);
                result[32..40].fill(0);
            }
            out.write_all(&result[24..48]).unwrap();
        } else {
            out.write_all(&[0; 24]).unwrap();
        }
