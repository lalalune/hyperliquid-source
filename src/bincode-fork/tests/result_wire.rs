use bincode_fork::{
    DecodeError as E, DecoderImpl, SliceReader,
    de::{ClientBlocksErrorWire as Server, ClientWire},
    standard,
};

fn check(
    data: &[u8],
    limit: u64,
    used: usize,
    cost: u64,
) -> Result<Result<Vec<ClientWire>, Server>, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let out =
        ClientWire::decode_result_with_calendar(&mut d, |_| panic!("unexpected calendar call"));
    assert_eq!(d.reader().remaining(), &data[used..]);
    assert_eq!(d.bytes_read(), cost);
    out
}

#[test]
fn result_diagnostics_and_units() {
    assert_eq!(check(&[0, 0, 99], 12, 2, 12), Ok(Ok(vec![])));
    for i in [0, 2, 3, 4] {
        assert_eq!(check(&[1, i, 99], 8, 2, 8), Ok(Err(Server::Unit(i.into()))));
    }
    assert!(
        matches!(check(&[251,2,0,99],4,3,4),Err(E::UnexpectedVariant{type_name,found:2,..}) if type_name.len()==156 && type_name.ends_with("::ClientBlocksError>"))
    );
    assert!(matches!(
        check(&[1, 7, 99], 8, 2, 8),
        Err(E::UnexpectedVariant {
            type_name: "ClientBlocksError",
            found: 7,
            ..
        })
    ));
}

#[test]
fn each_pair_reads_in_order() {
    for i in [1, 5, 6] {
        let data = [1, i, 251, 1, 2, 252, 3, 4, 5, 6, 99];
        assert_eq!(check(&data, 15, 2, 16), Err(E::LimitExceeded));
        assert_eq!(check(&data, 23, 5, 24), Err(E::LimitExceeded));
        assert_eq!(
            check(&data[..8], 24, 6, 24),
            Err(E::UnexpectedEnd { additional: 2 })
        );
        assert_eq!(
            check(&data, 24, 10, 24),
            Ok(Err(Server::Pair {
                index: i.into(),
                fields: [513, 0x06050403]
            }))
        );
    }
}
