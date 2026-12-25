// MIT. Error shape based on RE-005-node115-transport-runtime-logic-wave3-byte-matches.
#![forbid(unsafe_code)]
use std::collections::{BTreeSet, VecDeque};
pub enum Error {
    End,
    Overflow,
    Allocation,
    Io(std::io::Error, usize),
    Message(&'static str),
    Owned(String),
    Time(std::time::Duration),
    Serde(String),
}
type Done = Result<(), Error>;
#[repr(C)]
pub struct Encoder<W> {
    pub header: [u64; 2],
    pub out: W,
}
pub struct Bytes(pub Vec<u8>);
pub struct Count(pub usize);
pub trait Sink: Sized {
    fn append(&mut self, data: &[u8]) -> Done;
    fn word(&mut self, n: u64) -> Done;
    #[inline(always)]
    fn round(&mut self, n: u64) -> Done {
        self.word(n)?;
        Ok(())
    }
    fn tag(n: &u32, e: &mut Encoder<Self>) -> Done;
}
fn integer(w: &mut impl Sink, n: u64) -> Done {
    let (marker, width) = match n {
        0..=250 => return w.append(&[n as u8]),
        251..=65535 => (251, 2),
        65536..=4294967295 => (252, 4),
        _ => (253, 8),
    };
    w.append(&[marker])?;
    w.append(&n.to_le_bytes()[..width])
}
macro_rules! sink {
    ($ty:ty,$write:expr) => {
        impl Sink for $ty {
            #[inline(always)]
            fn append(&mut self, d: &[u8]) -> Done {
                ($write)(self, d);
                Ok(())
            }
            #[inline(never)]
            fn word(&mut self, n: u64) -> Done {
                std::hint::black_box((&mut *self, n));
                std::hint::black_box(integer(self, n))
            }
            #[inline(never)]
            fn tag(n: &u32, e: &mut Encoder<Self>) -> Done {
                std::hint::black_box((n, &mut *e));
                std::hint::black_box(integer(&mut e.out, *n as u64))
            }
        }
    };
}
sink!(Count, |w: &mut Count, d: &[u8]| w.0 += d.len());
sink!(Bytes, |w: &mut Bytes, d: &[u8]| w.0.extend_from_slice(d));
pub enum Request {
    Blocks(u64, u64),
    Peers,
    Status,
}
#[repr(C)]
pub struct Peer(pub [u8; 4], pub Detail);
pub struct Detail {
    pub flag: bool,
    pub stamp: u64,
}
pub struct Status {
    pub first: usize,
    pub second: usize,
    pub pair: (u64, u64),
    pub last: Option<u64>,
}
#[inline(never)]
pub fn request<W: Sink>(r: &&Request, e: &mut Encoder<W>) -> Done {
    emit(r, e)
}
#[inline(always)]
fn emit<W: Sink>(r: &Request, e: &mut Encoder<W>) -> Done {
    match r {
        Request::Blocks(a, b) => {
            W::tag(&0, e)?;
            e.out.round(*a)?;
            e.out.round(*b)?;
        }
        Request::Peers => {
            W::tag(&1, e)?;
            return Ok(());
        }
        Request::Status => {
            W::tag(&2, e)?;
            return Ok(());
        }
    }
    Ok(())
}
#[inline(never)]
pub fn status<W: Sink>(s: &Status, e: &mut Encoder<W>) -> Done {
    e.out.word(s.first as u64)?;
    e.out.word(s.second as u64)?;
    pair(&s.pair, e)?;
    optional(&s.last, e)?;
    Ok(())
}
#[inline(always)]
fn optional<W: Sink>(o: &Option<u64>, e: &mut Encoder<W>) -> Done {
    match o {
        None => e.out.append(&[0]),
        Some(n) => {
            e.out.append(&[1])?;
            e.out.round(*n)
        }
    }
}
#[inline(always)]
fn pair<W: Sink>(p: &(u64, u64), e: &mut Encoder<W>) -> Done {
    e.out.round(p.0)?;
    e.out.round(p.1)?;
    Ok(())
}
#[inline(never)]
pub fn peer(p: &Peer, e: &mut Encoder<Bytes>) -> Done {
    ip(&p.0, e)?;
    detail(&p.1, e)?;
    Ok(())
}
#[inline(always)]
fn ip(a: &[u8; 4], e: &mut Encoder<Bytes>) -> Done {
    Bytes::tag(&0, e)?;
    e.out.append(&{ *a })?;
    Ok(())
}
#[inline(always)]
fn detail(d: &Detail, e: &mut Encoder<Bytes>) -> Done {
    e.out.append(&[d.flag as u8])?;
    e.out.word(d.stamp)?;
    Ok(())
}
pub fn force(a: &&Request, s: &Status, c: &mut Encoder<Count>, b: &mut Encoder<Bytes>) -> Done {
    request(a, c)?;
    request(a, b)?;
    status(s, c)?;
    status(s, b)
}
pub fn reserve_words(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
pub fn reserve_arrays(v: &mut Vec<[u8; 32]>, n: usize) {
    v.reserve(n)
}
// Layout stand-ins at out-of-line codec boundaries.
pub struct Block(pub std::cell::Cell<u64>, pub u64);
pub enum Peers {
    Queue(VecDeque<[u64; 3]>),
    Tree(BTreeSet<[u64; 3]>),
}
pub enum Failure {
    Restricted,
    Range(u64, u64),
    Limit,
    Busy,
    Empty,
    Early(u64, u64),
    Late(u64, u64),
}
pub enum Response {
    Blocks(Result<Vec<Block>, Failure>),
    Peers(Peers),
    Status(Option<Status>),
}
macro_rules! boundary {
    ($name:ident,$ty:ty) => {
        #[inline(never)]
        fn $name<W: Sink>(item: &$ty, e: &mut Encoder<W>) -> Done {
            std::hint::black_box((item, e));
            std::hint::black_box(Err(Error::End))
        }
    };
}
boundary!(block, Block);
boundary!(queue, VecDeque<[u64; 3]>);
boundary!(tree, BTreeSet<[u64; 3]>);
#[inline(always)]
fn failure<W: Sink>(f: &Failure, e: &mut Encoder<W>) -> Done {
    macro_rules! code {($n:literal $(,$a:expr,$b:expr)?)=>{{
 W::tag(&$n,e)?;
 $(e.out.round(*$a)?;e.out.round(*$b)?;)?
 Ok(())
 }}}
    match f {
        Failure::Restricted => code!(0),
        Failure::Range(a, b) => code!(1, a, b),
        Failure::Limit => code!(2),
        Failure::Busy => code!(3),
        Failure::Empty => code!(4),
        Failure::Early(a, b) => code!(5, a, b),
        Failure::Late(a, b) => code!(6, a, b),
    }
}
#[inline(always)]
fn blocks<W: Sink>(r: &Result<Vec<Block>, Failure>, e: &mut Encoder<W>) -> Done {
    match r {
        Ok(rows) => {
            W::tag(&0, e)?;
            let count = rows.len() as u64;
            e.out.word(count)?;
            for row in rows {
                block(row, e)?;
            }
            Ok(())
        }
        Err(f) => {
            W::tag(&1, e)?;
            failure(f, e)
        }
    }
}
#[inline(always)]
fn payload<W: Sink>(r: &Response, e: &mut Encoder<W>) -> Done {
    match r {
        Response::Blocks(v) => {
            W::tag(&0, e)?;
            blocks(v, e)?;
            Ok(())
        }
        Response::Peers(p) => {
            W::tag(&1, e)?;
            peers(p, e)?;
            Ok(())
        }
        Response::Status(s) => {
            W::tag(&2, e)?;
            maybe_status(s, e)?;
            Ok(())
        }
    }
}
fn peers<W: Sink>(p: &Peers, e: &mut Encoder<W>) -> Done {
    match p {
        Peers::Queue(q) => queue(q, e),
        Peers::Tree(t) => tree(t, e),
    }?;
    Ok(())
}
fn maybe_status<W: Sink>(s: &Option<Status>, e: &mut Encoder<W>) -> Done {
    match s {
        None => e.out.append(&[0]),
        Some(x) => {
            e.out.append(&[1])?;
            status(x, e)?;
            Ok(())
        }
    }
}
#[inline(never)]
pub fn response<W: Sink>(r: &&Response, e: &mut Encoder<W>) -> Done {
    payload(r, e)
}
pub fn instantiate(r: &&Response, c: &mut Encoder<Count>, b: &mut Encoder<Bytes>) -> Done {
    response(r, c)?;
    response(r, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(
        mut encode: impl FnMut(&mut Encoder<Bytes>, &mut Encoder<Count>) -> Done,
        expected: &[u8],
    ) {
        let mut v = Encoder {
            header: [11, 12],
            out: Bytes(vec![99]),
        };
        let mut c = Encoder {
            header: [11, 12],
            out: Count(1),
        };
        assert!(encode(&mut v, &mut c).is_ok());
        assert_eq!(v.out.0[0], 99);
        assert_eq!(&v.out.0[1..], expected);
        assert_eq!(c.out.0, expected.len() + 1);
    }
    #[test]
    fn requests() {
        for (r, data) in [
            (Request::Blocks(250, 251), vec![0, 250, 251, 251, 0]),
            (Request::Peers, vec![1]),
            (Request::Status, vec![2]),
        ] {
            check(
                |v, c| {
                    request(&&r, v)?;
                    request(&&r, c)
                },
                &data,
            );
        }
    }
    #[test]
    fn responses() {
        let status = Status {
            first: 65535,
            second: 65536,
            pair: (0, 1),
            last: Some(4294967296),
        };
        let mut cases = vec![
            (
                Response::Status(Some(status)),
                vec![
                    2, 1, 251, 255, 255, 252, 0, 0, 1, 0, 0, 1, 1, 253, 0, 0, 0, 0, 1, 0, 0, 0,
                ],
            ),
            (Response::Status(None), vec![2, 0]),
            (Response::Blocks(Ok(vec![])), vec![0, 0, 0]),
        ];
        for (i, f) in [
            Failure::Restricted,
            Failure::Range(7, 8),
            Failure::Limit,
            Failure::Busy,
            Failure::Empty,
            Failure::Early(7, 8),
            Failure::Late(7, 8),
        ]
        .into_iter()
        .enumerate()
        {
            let mut expected = vec![0, 1, i as u8];
            if matches!(i, 1 | 5 | 6) {
                expected.extend([7, 8]);
            }
            cases.push((Response::Blocks(Err(f)), expected));
        }
        for (r, data) in cases {
            check(
                |v, c| {
                    response(&&r, v)?;
                    response(&&r, c)
                },
                &data,
            );
        }
    }
    #[test]
    fn entry_and_stop() {
        let mut e = Encoder {
            header: [0; 2],
            out: Bytes(vec![]),
        };
        assert!(peer(
            &Peer(
                [1, 2, 3, 4],
                Detail {
                    flag: true,
                    stamp: 255
                }
            ),
            &mut e
        )
        .is_ok());
        assert_eq!(e.out.0, [0, 1, 2, 3, 4, 1, 251, 255, 0]);
        e.out.0.clear();
        assert!(matches!(
            response(&&Response::Peers(Peers::Queue(VecDeque::new())), &mut e),
            Err(Error::End)
        ));
        assert_eq!(e.out.0, [1]);
    }
}
