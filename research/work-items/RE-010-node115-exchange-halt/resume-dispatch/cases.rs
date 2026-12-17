fn main() {
    std::hint::black_box(check_4c8 as *const ());
    std::hint::black_box(dex_ex_ch7c0_hip3_check_308 as *const ());
    use std::io::{Read, Write};
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for case in input.chunks_exact(136) {
        let asset = u16::from_le_bytes(case[..2].try_into().unwrap()) as usize;
        let index = asset / 10000;
        let mut ex = ExchangeCh7c0 {
            _pad0: [0; 0x90],
            field_90: [0; 8],
            _pad2: [0; 0x7c0 - 0x98],
            chs: vec![tests::row(i64::MIN, case[2]), tests::row(0, case[2])],
            field_7d8: [0; 8],
        };
        if case[3] == 0 {
            ex.chs[index].field_4c8.remove(&asset);
        }
        let other = ex.chs[1 - index].field_4c8.clone();
        let address = case[4..24].try_into().unwrap();
        let mut called = false;
        let mut scratch = [0xa5; 112];
        let mut result = [0xa5; 128];
        resume_dispatch(
            &mut ex,
            asset,
            address,
            |owner, who, selector| {
                assert_eq!((who, selector), (address, 4));
                assert_eq!(owner.chs[index].field_4c8.contains(&asset), case[3] != 0);
                called = true;
                case[24..136].try_into().unwrap()
            },
            &mut scratch,
            &mut result,
        );
        assert_eq!(ex.chs[1 - index].field_4c8, other);
        out.write_all(&result).unwrap();
        out.write_all(&[called as u8, ex.chs[index].field_4c8.contains(&asset) as u8])
            .unwrap();
    }
}
