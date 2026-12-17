use recovered::{PresentPayload, StateRecord};
struct Leaf(u8);
impl Encode for Leaf {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&[self.0])
    }
}
#[derive(Default)]
struct Trace { bytes: Vec<u8>, calls: Vec<Vec<u8>>, fail: Option<usize> }
impl Writer for Trace {
    fn write(&mut self, b: &[u8]) -> Result<(), EncodeError> {
        self.calls.push(b.to_vec());
        if self.fail == Some(self.calls.len()-1) { return Err(EncodeError::Other("injected")); }
        self.bytes.extend_from_slice(b); Ok(())
    }
}
fn main() {
    let scalar: &[(u64,&[u8])] = &[
        (0,&[0]),(250,&[250]),(251,&[251,251,0]),(65535,&[251,255,255]),
        (65536,&[252,0,0,1,0]),(u32::MAX as u64,&[252,255,255,255,255]),
        (1u64<<32,&[253,0,0,0,0,1,0,0,0]),(u64::MAX,&[253,255,255,255,255,255,255,255,255])];
    let counts: &[(usize,&[u8])] = &[(0,&[0]),(1,&[1]),(2,&[2]),(250,&[250]),(251,&[251,251,0]),(65535,&[251,255,255]),(65536,&[252,0,0,1,0])];
    let (v,s,a,b,t)=(Leaf(0xe1),Leaf(0xe2),Leaf(0xe3),Leaf(0xe4),Leaf(0xe5));
    let mut fixtures=0; let mut failures=0;
    for &(n,prefix) in scalar { for &(count,count_bytes) in counts { for tag in 0..3 {
        let rows: Vec<_>=(0..count).map(|i|Leaf((i%239) as u8)).collect();
        let optional=match tag { 0=>None,1=>Some(PresentPayload::At38(&a)),_=>Some(PresentPayload::At30(&b)) };
        let record=StateRecord{scalar_at90:n,rows:&rows,field_at18:&v,field_at98:&s,optional,tail_at50:&t};
        let mut expected=vec![0xaa]; expected.extend_from_slice(prefix);expected.extend_from_slice(count_bytes);
        expected.extend(rows.iter().map(|r|r.0));expected.extend([0xe1,0xe2,if tag==0{0}else{1}]);
        if tag!=0 {expected.push(if tag==1{0xe3}else{0xe4});}expected.push(0xe5);
        let mut encoder=EncoderImpl::new(Trace{bytes:vec![0xaa],..Trace::default()},bincode_fork::standard());
        record.encode(&mut encoder).unwrap();let trace=encoder.into_writer();assert_eq!(trace.bytes,expected);
        let mut vector=EncoderImpl::new(bincode_fork::VecWriter::new(),bincode_fork::standard());
        record.encode(&mut vector).unwrap();assert_eq!(vector.into_writer().into_inner(),expected[1..]);
        let mut size=EncoderImpl::new(bincode_fork::SizeWriter::new(),bincode_fork::standard());
        record.encode(&mut size).unwrap();assert_eq!(size.into_writer().bytes_written as usize,expected.len()-1);
        fixtures+=1;
        if count<=2 {for fail in 0..trace.calls.len() {
            let mut encoder=EncoderImpl::new(Trace{bytes:vec![0xaa],fail:Some(fail),..Trace::default()},bincode_fork::standard());
            assert!(matches!(record.encode(&mut encoder),Err(EncodeError::Other("injected"))));
            let result=encoder.into_writer();assert_eq!(result.calls,&trace.calls[..=fail]);
            let mut bytes=vec![0xaa];for call in &trace.calls[..fail]{bytes.extend(call);}assert_eq!(result.bytes,bytes);
            failures+=1;
        }}
    }}}
    println!("production: {fixtures} wire fixtures, {failures} first-error controls passed");
}
