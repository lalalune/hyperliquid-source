// MIT. Independent bounded model derived from #115 instructions.
use rmp_serde::decode::Error;
#[repr(C)]
pub struct State { pub reader: usize, pub length: u32, pub phase: u8, pub padding: [u8; 3] }
extern "Rust" {
    fn next_byte(state: &mut State) -> Result<u8, Error>;
    fn invalid_length(length: usize) -> Error;
}
#[no_mangle]
pub unsafe fn extension_sequence(mut state: State) -> Result<[u8;32], Error> {
    let mut bytes = [0;32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        if state.phase == 2 { return Err(invalid_length(i)); }
        *byte = next_byte(&mut state)?;
    }
    if state.phase != 2 {
        if let Ok(_) = next_byte(&mut state) { return Err(invalid_length(33)); }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use alt_evm_primitives::FixedBytes;
    // Test helper replacements model only established normal-return categories.
    // Error strings/allocators and the original native reader layout are excluded.
    struct Reader { bytes: Vec<u8>, pos: usize, calls: usize, synthetic: bool, fail: Option<usize> }
    #[no_mangle]
    unsafe fn next_byte(state: &mut State) -> Result<u8, Error> {
        let r = &mut *(state.reader as *mut Reader);
        let call = r.calls; r.calls += 1;
        if r.synthetic {
            if r.fail == Some(call) { return Err(Error::Syntax("injected".into())); }
            if call + 1 == state.length as usize { state.phase = 2; }
            return Ok(call as u8);
        }
        match state.phase {
            0 => {
                if r.pos == r.bytes.len() { return Err(Error::InvalidDataRead(std::io::ErrorKind::UnexpectedEof.into())); }
                let tag = r.bytes[r.pos]; r.pos += 1; state.phase = 1;
                if tag >= 128 { Err(Error::Syntax("negative tag cannot be u8".into())) } else { Ok(tag) }
            }
            1 => {
                let n = state.length as usize;
                if r.bytes.len() - r.pos < n { return Err(Error::InvalidDataRead(std::io::ErrorKind::UnexpectedEof.into())); }
                r.pos += n; state.phase = 2;
                Err(Error::Syntax("bytes cannot be u8".into()))
            }
            _ => Err(Error::Syntax("reserved phase: outside normal caller contract".into())),
        }
    }
    #[no_mangle]
    fn invalid_length(n: usize) -> Error { Error::LengthMismatch(n as u32) }
    fn run(bytes: Vec<u8>, length: u32, phase: u8) -> (Result<[u8;32],Error>, usize, usize) {
        let mut r = Reader { bytes, pos:0, calls:0, synthetic:false, fail:None };
        let result = unsafe { extension_sequence(State { reader: &mut r as *mut _ as usize, length, phase, padding:[0;3] }) };
        (result,r.pos,r.calls)
    }
    #[derive(Deserialize)]
    #[serde(rename = "_ExtStruct")]
    struct Extension(FixedBytes<32>);
    #[test]
    fn real_extension_state_cone_and_source_oracle() {
        for tag in 0..=255u8 {
            for len in [0,1,2,31,32,33,255] {
                for available in [0,1,2,31,32,33,255] {
                    let mut bytes = vec![tag]; bytes.extend(std::iter::repeat_n(0x5a,available));
                    let (result,pos,calls)=run(bytes.clone(),len,0);
                    let syntax=tag>=128 || available>=len as usize;
                    assert!(matches!(result,Err(Error::Syntax(_))) == syntax);
                    assert!(result.is_err());
                    assert_eq!(pos,if tag<128 && available>=len as usize {1+len as usize} else {1});
                    assert_eq!(calls,if tag<128 {2} else {1});
                    let mut wire=vec![0xc7,len as u8];wire.extend(bytes);
                    let oracle=rmp_serde::from_slice::<Extension>(&wire);
                    assert!(matches!(oracle,Err(Error::Syntax(_))) == syntax);
                    assert!(oracle.is_err());
                }
            }
        }
        assert!(matches!(run(vec![],0,0).0,Err(Error::InvalidDataRead(_))));
        assert!(matches!(run(vec![],u32::MAX,1).0,Err(Error::InvalidDataRead(_))));
        assert!(matches!(run(vec![],0,2).0,Err(Error::LengthMismatch(0))));
    }
    #[test]
    fn abstract_loop_boundaries_and_error_propagation() {
        for length in 1..=33 {
            for fail in (0..=33).map(Some).chain(std::iter::once(None)) {
                let mut r=Reader {bytes:vec![],pos:0,calls:0,synthetic:true,fail};
                let result=unsafe {extension_sequence(State {reader:&mut r as *mut _ as usize,length,phase:0,padding:[0;3]})};
                if fail.is_some_and(|i| i<32 && i<length as usize) {
                    assert!(matches!(result,Err(Error::Syntax(_))));
                    assert_eq!(r.calls,fail.unwrap()+1);
                } else if length<32 {assert!(matches!(result,Err(Error::LengthMismatch(n)) if n==length));}
                else if length==32 || fail==Some(32) {assert_eq!(result.unwrap(),std::array::from_fn(|i|i as u8));}
                else {assert!(matches!(result,Err(Error::LengthMismatch(33))));}
            }
        }
    }
}
