use node115_hip3_disabled_record::{Mode, SubDeployerError, try_write_sub_deployers};

fn main() {
    let mut leaf = [0; 232];
    leaf[230] = 2;
    for (i, b) in leaf[8..48].iter_mut().enumerate() {
        *b = i as u8;
    }
    for tree in [false, true] {
        for mode in [Mode::Array, Mode::Map] {
            for tag in 0..23 {
                let mut schema = [0; 112];
                schema[104] = 2;
                let mut rows = [0; 64];
                rows[0] = tag;
                rows[8] = 2;
                rows[24] = 2;
                rows[32] = 9;
                let mut outer = [0; 288];
                if tree {
                    schema[87] = 128;
                    schema[88] = 1;
                    outer[274] = 2;
                    outer[276] = tag;
                    outer[277] = 9;
                    outer[8..32].copy_from_slice(&rows[8..32]);
                } else {
                    schema[80] = 2;
                }
                for stop in 0.. {
                    let mut calls = 0;
                    let result = try_write_sub_deployers(
                        &schema,
                        &rows,
                        mode,
                        |id| match id {
                            1 => Some(&outer[..]),
                            2 => Some(&leaf[..]),
                            _ => None,
                        },
                        |bytes| {
                            let i = calls;
                            calls += 1;
                            if i == stop {
                                return Err([i, !i]);
                            }
                            for b in bytes {
                                print!("{b:02x}");
                            }
                            print!(" ");
                            Ok(())
                        },
                    );
                    if result.is_ok() {
                        assert_eq!(calls, stop);
                        println!("ok");
                        break;
                    }
                    assert_eq!(calls, stop + 1);
                    assert_eq!(result, Err(SubDeployerError::Write([stop, !stop])));
                    println!("err");
                }
            }
        }
    }
}
