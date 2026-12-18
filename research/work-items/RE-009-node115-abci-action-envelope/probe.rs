//! #115 envelope bytes used by the optional observer in the ABCI action path.
//! Object-only comparison. No action encoding implementation is assumed here.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Inferred fields and offsets. The two four-limb groups and trailing
// byte are opaque input. Neither group is interpreted or validated.
#[repr(C)]
pub struct Envelope {
    deadline: Option<u64>,
    action: [u64; 30],
    words: [[u64; 4]; 2],
    tail: u8,
    nonce: u64,
    who: Flagged,
    flag: bool,
}
// Only the extent, alignment and success niche matter to this caller.
#[repr(u16, align(16))]
pub enum Status {
    Wide([u64; 13]),
    End = 417,
}
type Output = Result<Vec<u8>, Status>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn action_data(action: &[u64; 30]) -> Output;
}
// The child at 0x36c5720 is unresolved. This boundary keeps its direct call.
#[cfg(test)]
fn action_data(action: &[u64; 30]) -> Output {
    match action[0] {
        0 => Ok(Vec::new()),
        1 => Ok(vec![0xde, 0xad]),
        _ => Err(Status::End),
    }
}
#[inline(never)]
fn payload(action: &[u64; 30]) -> Output {
    action_data(action)
}
#[inline(never)]
pub fn message(e: &mut Envelope) -> Output {
    let Envelope {
        ref action,
        nonce,
        who,
        flag,
        deadline,
        ..
    } = *e;
    let data = payload(action)?;
    Ok({
        let mut bytes = prefix(e.words, e.tail);
        bytes.extend(nonce.to_be_bytes());
        if who.0 == 1 {
            let user = who.1;
            bytes.push(1);
            bytes.extend(user);
        } else {
            bytes.push(0);
        }
        bytes.push(flag as u8);
        if let Some(d) = deadline {
            bytes.push(1);
            bytes.extend(d.to_be_bytes());
        } else {
            bytes.push(0);
        }
        bytes.extend(data);
        bytes
    })
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(message as *const ());
}

#[inline]
fn prefix(words: [[u64; 4]; 2], tail: u8) -> Vec<u8> {
    let mut bytes = vec![0; 65];
    for j in 0..2 {
        for i in 0..4 {
            let off = 32 * j + 8 * i;
            bytes[off..off + 8].copy_from_slice(&words[j][3 - i].to_be_bytes());
        }
    }
    bytes[64] = tail;
    bytes
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Flagged(u8, [u8; 20]);

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Envelope>() == 0x168);
    assert!(offset_of!(Envelope, action) == 16);
    assert!(offset_of!(Envelope, words) == 0x100);
    assert!(offset_of!(Envelope, tail) == 0x140);
    assert!(offset_of!(Envelope, nonce) == 0x148);
    assert!(offset_of!(Envelope, who) == 0x150);
    assert!(offset_of!(Envelope, flag) == 0x165);
    assert!(size_of::<Output>() == 112);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Envelope {
        Envelope {
            deadline: None,
            action: [0; 30],
            words: [[1, 2, 3, 4], [5, 6, 7, 8]],
            tail: 0xfc,
            nonce: 0x1020304050607080,
            who: Flagged(0, [0xaa; 20]),
            flag: true,
        }
    }
    #[test]
    fn byte_order_and_absent_fields() {
        let v = message(&mut row()).ok().unwrap();
        assert_eq!(v.len(), 76);
        for (chunk, byte) in v[..64].chunks_exact(8).zip([4, 3, 2, 1, 8, 7, 6, 5]) {
            assert_eq!(chunk, [0, 0, 0, 0, 0, 0, 0, byte]);
        }
        assert_eq!(&v[64..], &[0xfc, 16, 32, 48, 64, 80, 96, 112, 128, 0, 1, 0]);
    }
    #[test]
    fn presence_and_suffix() {
        for tag in [0, 1, 2, 255] {
            for deadline in [None, Some(0), Some(0x0102030405060708)] {
                let mut e = row();
                e.action[0] = 1;
                e.flag = false;
                e.who = Flagged(tag, std::array::from_fn(|i| i as u8));
                e.deadline = deadline;
                let v = message(&mut e).ok().unwrap();
                let mut expected = vec![u8::from(tag == 1)];
                if tag == 1 {
                    expected.extend(0..20);
                }
                expected.push(0);
                expected.push(deadline.is_some() as u8);
                if let Some(d) = deadline {
                    expected.extend(d.to_be_bytes());
                }
                expected.extend([0xde, 0xad]);
                assert_eq!(&v[73..], expected);
            }
        }
    }
    #[test]
    fn forward_error() {
        let mut e = row();
        e.action[0] = 2;
        assert!(matches!(message(&mut e), Err(Status::End)));
    }
}
