// Standalone RE-005 differential driver. Only the object build uses
// the unresolved unsigned-writer symbol. That object is never linked.
#[cfg(object_probe)]
mod object {
    #[repr(C)]
    pub struct Writer {
        out: Vec<u8>,
        config: [u8; 3],
        mode: u8,
    }

    extern "Rust" {
        fn uint(out: &mut Vec<u8>, value: u64) -> [u64; 2];
    }

    #[no_mangle]
    pub fn quorum(status: &mut [u64; 3], w: &mut Writer, value: u64) {
        codec::write_quorum_status(status, &mut w.out, w.mode, value, |out, n| unsafe {
            uint(out, n)
        });
    }
}

#[cfg(not(object_probe))]
fn main() {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    for mode in 0..=255 {
        let mut status = [0x55; 3];
        for tag in [0, 2, 1, 2, 3, 2, u64::MAX, 2] {
            let value = u64::MAX - u64::from(mode);
            let mut out = Vec::from(*b"abc");
            codec::write_quorum_status(&mut status, &mut out, mode, value, |buf, n| {
                assert_eq!(n, value);
                if tag == 2 {
                    codec::proposal::ProposalValue::Unsigned(n).append(buf);
                }
                [tag, value]
            });
            for word in status {
                stdout.write_all(&word.to_le_bytes()).unwrap();
            }
            stdout.write_all(&[out.len() as u8]).unwrap();
            stdout.write_all(&out).unwrap();
        }
    }
}
