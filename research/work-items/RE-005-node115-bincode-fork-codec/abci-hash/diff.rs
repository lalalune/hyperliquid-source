use net_utils::{
    GreetingHash as Front,
    bincode_fork::{
        Decode, DecoderImpl, SliceReader, abci::GreetingHash as Fork, decode_from_slice,
        encode_into_slice, encode_size, encode_to_vec, standard,
    },
};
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
fn main() {
    let (mut rows, mut cuts) = (0, 0);
    for line in include_str!("../../../../src/node115-greeting-encoder/tests/schema.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("summary"))
    {
        let hex = line.split('\t').nth(2).unwrap();
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (_, skip) = decode_from_slice::<(u32, Vec<u8>, u64)>(&raw, standard()).unwrap();
        let v = &raw[skip..];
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
        rows += 1;
    }
    assert_eq!(rows, 18);
    println!("fixtures={rows} rejected_input_and_output_cuts={cuts}");
    let mut v = vec![0; 33];
    v.extend([1, 254]);
    for input in [&v[..], &[2, 255]] {
        probe::<Front>(input);
        probe::<Fork>(input);
    }
}
