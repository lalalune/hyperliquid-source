fn emit(result: account_response::Response) {
    let mut bytes = Vec::new();
    position_json::write_json(&mut bytes, &result).unwrap();
    println!("{}", String::from_utf8(bytes).unwrap());
}

fn edge(tag: u32) {
    let mut name: Vec<u8> = (0..=31).collect();
    name.extend_from_slice("A/\"\\é🦀".as_bytes());
    let mut row = grouped::Grouped {
        candidate: Some(0.0),
        response: direct::Response {
            asset: asset::Asset {
                decimals: 0,
                name: name.into_boxed_slice(),
            },
            range: 255,
            numbers: numeric::Numeric {
                tag,
                divisor: u32::MAX,
                entry_price: Some(-0.0),
                values: [-1., 2., 3., -4., 5., 6., 7., 8., 9.],
            },
        },
    };
    let mut bytes = Vec::new();
    position_json::position(&mut bytes, &row).unwrap();
    println!("{}", String::from_utf8(bytes).unwrap());
    row.response.asset.name = Box::new([255]);
    assert_eq!(
        position_json::position(&mut Vec::new(), &row)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}
