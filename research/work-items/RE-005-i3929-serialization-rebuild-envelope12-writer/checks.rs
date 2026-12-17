use bincode_fork::{Encode, EncodeError, EncoderImpl, Writer, standard};
use bincode_fork::forward::Envelope12;
struct Leaf([u8; 3]);
impl Encode for Leaf {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.0)
    }
}
type Frame<'a> = Envelope12<'a, Leaf, Leaf, Leaf>;
#[derive(Default)]
struct Trace { bytes: Vec<u8>, chunks: Vec<Vec<u8>>, calls: usize, fail: Option<usize> }
impl Writer for Trace {
    fn write(&mut self, b: &[u8]) -> Result<(), EncodeError> {
        let at = self.calls;
        self.calls += 1;
        if self.fail == Some(at) { return Err(EncodeError::Other("injected")); }
        self.chunks.push(b.to_vec()); self.bytes.extend_from_slice(b); Ok(())
    }
}
fn check(frame: Frame<'_>, expected: Vec<u8>) -> usize {
    let mut e = EncoderImpl::new(Trace::default(), standard());
    frame.encode(&mut e).unwrap();
    let good = e.into_writer();
    assert_eq!(good.bytes, expected);
    for fail in 0..good.calls {
        let mut e = EncoderImpl::new(Trace { fail: Some(fail), ..Trace::default() }, standard());
        assert!(matches!(frame.encode(&mut e), Err(EncodeError::Other("injected"))));
        let bad = e.into_writer();
        assert_eq!(bad.calls, fail + 1);
        assert_eq!(bad.chunks, good.chunks[..fail]);
        assert_eq!(bad.bytes, good.chunks[..fail].concat());
    }
    good.calls
}
fn main() {
    let fixed = core::array::from_fn(|i| (i * 7 + 1) as u8);
    let a = Leaf([0xa0, 0xa1, 0xa2]); let b = Leaf([0xb0, 0xb1, 0xb2]);
    let rows = [Leaf([0xc0,0xc1,0xc2]), Leaf([0xd0,0xd1,0xd2])];
    let mut cases = 0; let mut faults = 0;
    macro_rules! run { ($f:expr, $bytes:expr) => {{ cases += 1; faults += check($f,$bytes); }} }
    run!(Frame::V0(&a), vec![0,0xa0,0xa1,0xa2]);
    run!(Frame::V4(&b), vec![4,0xb0,0xb1,0xb2]);
    for (f,t) in [(Frame::V5,5),(Frame::V6,6),(Frame::V7,7),(Frame::V8,8)] { run!(f,vec![t]); }
    // Literal fixtures from the 1/3/5/9-byte target varint branches.
    let scalars: &[(usize,&[u8])] = &[
        (0,&[0]),(1,&[1]),(250,&[250]),(251,&[251,251,0]),
        (65535,&[251,255,255]),(65536,&[252,0,0,1,0]),
        (0xffff_ffff,&[252,255,255,255,255]),
        (0x1_0000_0000,&[253,0,0,0,0,1,0,0,0]),
        (usize::MAX,&[253,255,255,255,255,255,255,255,255]),
    ];
    for &(number,prefix) in scalars {
        for (f,t) in [(Frame::V3{number,fixed:&fixed},3),
                      (Frame::V9{number,fixed:&fixed},9),
                      (Frame::V10{number,fixed:&fixed},10)] {
            let mut bytes=vec![t]; bytes.extend(prefix); bytes.extend(fixed); run!(f,bytes);
        }
        for count in 0..=2 {
            let mut bytes=vec![2]; bytes.extend(prefix); bytes.extend(fixed); bytes.push(count as u8);
            for row in &rows[..count] { bytes.extend(row.0); }
            run!(Frame::V2{number,fixed:&fixed,rows:&rows[..count]},bytes);
        }
    }
    for &(len,prefix) in &scalars[..6] {
        let body: Vec<u8> = (0..len).map(|i|(i.wrapping_mul(131)) as u8).collect();
        let mut bytes=vec![1]; bytes.extend(prefix); bytes.extend(&body);
        run!(Frame::V1(&body),bytes);
    }
    for bytes in [[0;8],[255;8],[0,0,0,0,0,0,0,128],[1,0,0,0,0,0,248,127],[0,1,2,3,4,5,6,7]] {
        let mut expected=vec![11]; expected.extend(bytes); run!(Frame::V11(bytes),expected);
    }
    println!("PASS {cases} wire fixtures; {faults} write-failure controls; all 12 tags");
}
