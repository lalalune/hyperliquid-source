
#[repr(C)]
pub struct KeyArc40Dir(pub [u8; 32], pub Arc<P1>);
const _: () = assert!(core::mem::size_of::<KeyArc40Dir>() == 40);
impl Decode for KeyArc40Dir {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let a = u64::decode(d)?;
        Ok(KeyArc40Dir([a as u8; 32], Arc::new(P1(vec![a as u8], Box::new(|| ())))))
    }
}
#[inline(never)]
pub fn grow_host_40(v: &mut Vec<KeyArc40Dir>, a: KeyArc40Dir) {
    v.push(a);
}
