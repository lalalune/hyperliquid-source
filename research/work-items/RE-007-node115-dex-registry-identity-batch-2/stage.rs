#![forbid(unsafe_code)]
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use dex_registry::{
    msgpack, sub_deployers::encode_address_field, sub_deployers::Hip3DeployAction, Address,
};
use std::collections::BTreeSet;
use std::hint::black_box;
type Users = BTreeSet<Address>;
#[repr(C)]
struct Encoder {
    out: Vec<u8>,
    config: [u8; 4],
    mode: u8,
}
#[repr(u64)]
enum WriteErr {
    Marker(std::io::Error),
    Data(std::io::Error),
}
enum EncodeErr {
    Write(WriteErr),
    Invalid,
    Depth,
    Other,
    Message(String),
}
type Status = Result<(), EncodeErr>;
struct Stage<'a> {
    bytes: Option<Vec<u8>>,
    e: &'a mut Encoder,
    hint: u32,
}
#[inline(never)]
fn integer(e: &mut Encoder, n: u64) -> Result<u64, WriteErr> {
    #[cfg(test)]
    if e.config[0] == 1 && n == 128 {
        return Err(WriteErr::Data(std::io::ErrorKind::WriteZero.into()));
    }
    msgpack::write_u64(&mut e.out, n);
    Ok(black_box(n))
}
#[inline(never)]
fn array(e: &mut Encoder, n: u32) -> Result<u64, WriteErr> {
    #[cfg(test)]
    if e.config[0] == 2 {
        return Err(WriteErr::Data(std::io::ErrorKind::WriteZero.into()));
    }
    msgpack::write_array_len(&mut e.out, n as usize);
    Ok(black_box(n as u64))
}
#[inline(never)]
fn addresses(e: &mut Encoder, users: &Users) -> Status {
    #[cfg(test)]
    if e.config[0] == 3 {
        return Err(EncodeErr::Depth);
    }
    encode_address_field(&mut e.out, &mut None, 2, users);
    black_box(Ok(()))
}
impl Stage<'_> {
    #[inline(always)]
    fn first(&mut self, a: &Hip3DeployAction) -> Status {
        if let Some(b) = &self.bytes {
            array(self.e, self.hint).map_err(EncodeErr::Write)?;
            for &x in b {
                integer(self.e, x as u64).map_err(EncodeErr::Write)?;
            }
            self.bytes = None;
        }
        variant(a, self.e)
    }
    #[inline(never)]
    fn tuple(&mut self, users: &Users) -> Status {
        if let Some(b) = &self.bytes {
            array(self.e, self.hint).map_err(EncodeErr::Write)?;
            for &x in b {
                integer(self.e, x as u64).map_err(EncodeErr::Write)?;
            }
            self.bytes = None;
        }
        addresses(self.e, users)
    }
    #[inline(never)]
    fn finish(self) -> Status {
        black_box(Ok(()))
    }
}
#[inline(never)]
fn variant(a: &Hip3DeployAction, e: &mut Encoder) -> Status {
    a.encode_msgpack(&mut e.out);
    black_box(Ok(()))
}
#[inline(never)]
fn element(a: &Hip3DeployAction, users: &Users, e: &mut Encoder) -> Status {
    let bytes = if e.mode == 2 {
        Some(Vec::new())
    } else {
        e.out.extend([0x92]);
        None
    };
    let mut s = Stage { bytes, e, hint: 2 };
    s.first(a)?;
    s.tuple(users)?;
    s.finish()
}
fn main() {
    let mut e = Encoder {
        out: Vec::new(),
        config: [0; 4],
        mode: black_box(2),
    };
    let _ = black_box(element(
        black_box(&Hip3DeployAction::SetOracle),
        black_box(&Users::new()),
        black_box(&mut e),
    ));
    black_box((
        Stage::finish as *const (),
        variant as *const (),
        integer as *const (),
        array as *const (),
        Vec::<usize>::reserve as *const (),
    ));
}

#[test]
fn element_modes() {
    use dex_registry::sub_deployers::encode_sub_deployer_element;
    for mode in [0, 1, 2, 3] {
        for a in Hip3DeployAction::ALL {
            for users in [Users::new(), Users::from([[0xff; 20], [0x11; 20]])] {
                let mut expected = Vec::new();
                encode_sub_deployer_element(&mut expected, a, &users);
                let mut e = Encoder {
                    out: Vec::new(),
                    config: [0; 4],
                    mode,
                };
                assert!(element(&a, &users, &mut e).is_ok());
                assert_eq!(e.out, expected);
            }
        }
    }
}
#[test]
fn pending_bytes() {
    for pending in [None, Some(vec![]), Some(vec![0, 127, 128, 255])] {
        for hint in [2, 15, 16, 65535, 65536] {
            let mut expected = Vec::new();
            encode_address_field(&mut expected, &mut pending.clone(), hint, &Users::new());
            let mut e = Encoder {
                out: Vec::new(),
                config: [0; 4],
                mode: 2,
            };
            let mut s = Stage {
                bytes: pending.clone(),
                e: &mut e,
                hint,
            };
            assert!(s.tuple(&Users::new()).is_ok());
            assert!(s.bytes.is_none());
            assert_eq!(e.out, expected);
        }
    }
}

#[test]
fn pending_on_error() {
    for (failure, expected) in [
        (1, &[0x93, 127][..]),
        (2, &[]),
        (3, &[0x93, 127, 0xcc, 128]),
    ] {
        let mut e = Encoder {
            out: Vec::new(),
            config: [failure, 0, 0, 0],
            mode: 2,
        };
        let mut s = Stage {
            bytes: Some(vec![127, 128]),
            e: &mut e,
            hint: 3,
        };
        assert!(s.tuple(&Users::new()).is_err());
        assert_eq!(s.bytes, (failure != 3).then(|| vec![127, 128]));
        assert_eq!(s.e.out, expected);
    }
}
