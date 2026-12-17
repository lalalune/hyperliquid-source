            row.field_4c8 = (0..6).chain(10000..10006).collect();
            match case[5] {
                0 | 1 => (),
                2 | 3 => row.field_4c8.extend([20000, 20001]),
                4 => { row.field_4c8.remove(&0); }
                5 => row.field_4c8.clear(),
                _ => unreachable!(),
            }
