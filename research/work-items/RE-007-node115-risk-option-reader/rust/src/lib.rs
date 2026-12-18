//! Independent observed-layout hypothesis for Node #115 0x3eed650.
//! Helper names describe roles; their implementations and original types remain unknown.
#[repr(C)]
pub struct Sequence { pub reader: *mut u8 }
#[repr(u32)]
pub enum FloatResult { Value(f64), Error(usize) }
extern "Rust" {
    fn next_present(sequence: &mut Sequence) -> Result<bool, usize>;
    fn read_float(reader: *mut u8) -> FloatResult;
}
#[no_mangle]
pub unsafe fn optional_float(out: &mut core::mem::MaybeUninit<Result<Option<f64>, usize>>, sequence: &mut Sequence) {
    out.write(match next_present(sequence) {
        Err(e) => Err(e),
        Ok(false) => Ok(None),
        Ok(true) => match read_float(sequence.reader) {
            FloatResult::Value(v) => Ok(Some(v)),
            FloatResult::Error(e) => Err(e),
        },
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! { static MODE: Cell<u8> = const { Cell::new(0) }; static READS: Cell<u8> = const { Cell::new(0) }; }
    #[export_name="next_present"]
    fn present(_: &mut Sequence) -> Result<bool,usize> {
        match MODE.get() { 0 => Ok(false), 1 => Err(0x1234), _ => Ok(true) }
    }
    #[export_name="read_float"]
    fn value(_: *mut u8) -> FloatResult {
        READS.set(READS.get()+1);
        if MODE.get()==2 { FloatResult::Error(0x5678) }
        else { FloatResult::Value(f64::from_bits(0x8000000000000000)) }
    }
    #[test]
    fn all_observed_branches_and_payload_bits() {
        let mut seq=Sequence { reader: core::ptr::null_mut() };
        for mode in 0..4 {
            MODE.set(mode); READS.set(0);
            let mut out=core::mem::MaybeUninit::uninit();
            unsafe { optional_float(&mut out,&mut seq); }
            let result=unsafe { out.assume_init() };
            match mode {
                0=>assert_eq!(result,Ok(None)),
                1=>assert_eq!(result,Err(0x1234)),
                2=>assert_eq!(result,Err(0x5678)),
                _=>assert_eq!(result.unwrap().unwrap().to_bits(),0x8000000000000000),
            }
            assert_eq!(READS.get(),u8::from(mode>=2));
        }
    }
}
