use node115_bridge_request_abi::invalidation::{encode, Error};
use std::io::{self, Read, Write};

fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut req = [0; 40];
    while input.read_exact(&mut req).is_ok() {
        let mut length = [0; 4];
        input.read_exact(&mut length).unwrap();
        let mut data = vec![0; u32::from_le_bytes(length) as usize];
        input.read_exact(&mut data).unwrap();
        let mut buf = vec![0xa5; data.len() + 200];
        let mut called = None;
        let result = encode(
            &req,
            |ptr, size| {
                called = Some((ptr, size));
                Some(&data)
            },
            &mut buf,
        );
        match result {
            Ok(n) => {
                assert_eq!(called, (n > 192).then_some((0x123456, n - 192)));
                assert!(buf[n..].iter().all(|&b| b == 0xa5));
                out.write_all(&buf[..n]).unwrap();
                buf.fill(0xa5);
                assert_eq!(
                    encode(&req, |_, _| Some(&data), &mut buf[..n - 1]),
                    Err(Error::ShortOutput)
                );
                if n > 192 {
                    assert_eq!(
                        encode(&req, |_, _| Some(&data[..n - 193]), &mut buf),
                        Err(Error::MissingMessages)
                    );
                }
                req[0] = 5;
                assert_eq!(
                    encode(&req, |_, _| panic!(), &mut buf),
                    Err(Error::OtherTag)
                );
            }
            Err(Error::CloneOverflow(size)) => {
                assert_eq!(called, None);
                out.write_all(&[0; 8]).unwrap();
                out.write_all(&size.to_le_bytes()).unwrap();
            }
            Err(Error::MissingMessages) => {
                let (_, size) = called.unwrap();
                out.write_all(&size.to_le_bytes()).unwrap();
            }
            Err(e) => panic!("{e:?}"),
        }
        assert!(buf.iter().all(|&b| b == 0xa5));
    }
}
