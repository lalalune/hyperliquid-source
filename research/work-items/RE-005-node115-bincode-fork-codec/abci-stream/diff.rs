use net_utils::{
    AbciStreamGreeting as Front,
    bincode_fork::{
        Decode, DecoderImpl, SliceReader, abci::AbciStreamGreeting as Fork, decode_from_slice,
        encode_into_slice, encode_size, encode_to_vec, standard,
    },
};
fn main() {
    let (mut rows, mut cuts) = (0, 0);
    let mut budgets = 0;
    let mut accepted = 0;
    for line in include_str!("../../../../src/node115-greeting-encoder/tests/schema.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let hex = line.split('\t').nth(2).unwrap();
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let v = &raw[..];
        let (a, n) = decode_from_slice::<Fork>(v, standard()).unwrap();
        let (b, m) = decode_from_slice::<Front>(v, standard()).unwrap();
        assert_eq!((n, m), (v.len(), v.len()));
        assert_eq!(encode_to_vec(&a, standard()).unwrap(), v);
        assert_eq!(encode_to_vec(&b, standard()).unwrap(), v);
        assert_eq!(encode_size(&a, standard()).unwrap(), v.len() as u64);
        let mut buf = vec![0; v.len()];
        for end in 0..v.len() {
            assert!(decode_from_slice::<Fork>(&v[..end], standard()).is_err());
            assert!(encode_into_slice(&a, &mut buf[..end], standard()).is_err());
            cuts += 1;
        }
        for limit in 0..=7000 {
            let c = standard().with_limit_bytes(limit);
            let mut d = DecoderImpl::new(SliceReader::new(v), c);
            let mut f = DecoderImpl::new(SliceReader::new(v), c);
            let result = Fork::decode(&mut d);
            let reference = Front::decode(&mut f);
            assert_eq!(result.is_ok(), reference.is_ok());
            assert_eq!(
                (d.bytes_read(), d.reader().remaining()),
                (f.bytes_read(), f.reader().remaining())
            );
            if let Ok(g) = result {
                assert_eq!(g, a);
                accepted += 1;
            } else {
                assert_eq!(result.unwrap_err(), reference.unwrap_err());
            }
            budgets += 1;
        }
        rows += 1;
    }
    assert_eq!(rows, 26);
    println!(
        "fixtures={rows} rejected_input_and_output_cuts={cuts} budgets={budgets} accepted={accepted}"
    );
    for tag in 2..=5 {
        let (g, n) = decode_from_slice::<Fork>(&[tag, 255], standard()).unwrap();
        assert_eq!(n, 1);
        assert_eq!(encode_to_vec(g, standard()).unwrap(), [tag]);
    }
    let mut bad = vec![0, 0, 0, 0];
    bad.extend([0; 32]);
    bad.extend([1, 254]);
    probe::<Front>(&bad);
    probe::<Fork>(&bad);
    probe::<Front>(&[0, 0, 0, 2, 255]);
    probe::<Fork>(&[0, 0, 0, 2, 255]);
}
fn probe<T: Decode>(v: &[u8]) {
    let mut d = DecoderImpl::new(SliceReader::new(v), standard().with_limit_bytes(1000));
    let err = T::decode(&mut d).err().unwrap();
    println!(
        "{} {err:?} charge={} remaining={}",
        std::any::type_name::<T>(),
        d.bytes_read(),
        d.reader().remaining().len()
    );
}
