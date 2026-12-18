use rmp::{encode::ValueWriteError, Marker};
use rmp_serde::encode::Error;
#[repr(C)]
pub struct Writer<'a> {
    buf: &'a mut Vec<u8>,
    prefix: [u8; 3],
    named: bool,
}
type Header = Result<Marker, ValueWriteError>;
type Key = Result<(), ValueWriteError>;
mod wire {
    use super::*;

    // Only the call to serialize_newtype_struct is in the measured window.
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn write_time(w: &mut Writer, name: &str, time: &Time) -> Result<(), Error>;
    }

    #[inline(never)]
    pub fn newtype(w: &mut Writer, name: &str, time: &Time) -> Result<(), Error> {
        #[cfg(not(test))]
        {
            write_time(w, name, time)
        }
        #[cfg(test)]
        {
            // Trace the call with a nil sentinel, without assuming the Time wire encoding.
            assert_eq!(name, "Time");
            assert_eq!(time.0, [1, 2, 3]);
            rmp::encode::write_nil(w.buf).unwrap();
            Ok(())
        }
    }
    #[inline(never)]
    pub fn map(w: &mut Writer, n: u32) -> Header {
        rmp::encode::write_map_len(w.buf, n)
    }
    #[inline(never)]
    pub fn array(w: &mut Writer, n: u32) -> Header {
        rmp::encode::write_array_len(w.buf, n)
    }
    #[inline(never)]
    pub fn key(w: &mut Writer, k: &str) -> Key {
        rmp::encode::write_str(w.buf, k)
    }
    #[inline(never)]
    pub fn uint(w: &mut Writer, n: u64) -> Header {
        rmp::encode::write_uint(w.buf, n)
    }
}
use wire::*;
impl Writer<'_> {
    fn start(&mut self, n: u32) -> Result<&mut Self, Error> {
        if self.named {
            map(self, n)?;
        } else {
            array(self, n)?;
        }
        Ok(self)
    }
    #[inline(always)]
    fn field(&mut self, k: &str, n: &u64) -> Result<(), Error> {
        if self.named as u8 == 1 {
            key(self, k)?;
        }
        uint(self, *n)?;
        Ok(())
    }
}
pub struct Stake {
    effective: u64,
    target: u64,
}
#[no_mangle]
pub fn stake(row: &Stake, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(2)?;
    s.field("e", &row.effective)?;
    s.field("t", &row.target)?;
    Ok(())
}

#[repr(transparent)]
pub struct Time(pub [u32; 3]);

#[repr(C)]
pub struct UserDelegation {
    wei: u64,
    time: Time,
}

impl Writer<'_> {
    #[inline(always)]
    fn time_field(&mut self, k: &str, time: &Time) -> Result<(), Error> {
        if self.named as u8 == 1 {
            key(self, k)?;
        }
        newtype(self, "Time", time)
    }
}

#[no_mangle]
pub fn timed(row: &UserDelegation, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(2)?;
    s.time_field("t", &row.time)?;
    s.field("w", &row.wei)?;
    Ok(())
}

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum Map<V> {
    Ring(VecDeque<([u8; 20], V)>),
    Tree(BTreeMap<[u8; 20], V>),
}
pub struct Rows<'a, V>(pub It<'a, V>);
pub enum It<'a, V> {
    Ring(vec_deque::Iter<'a, ([u8; 20], V)>),
    Tree(btree_map::Iter<'a, [u8; 20], V>),
}
impl<V> Map<V> {
    #[inline(always)]
    fn rows(&self) -> Rows<'_, V> {
        Rows(match self {
            Self::Ring(q) => It::Ring(q.iter()),
            Self::Tree(t) => It::Tree(t.iter()),
        })
    }
}
pub struct Delegations {
    users: Map<Map<UserDelegation>>,
    validators: Map<State>,
}
pub struct State {
    amounts: Map<[u64; 3]>,
    total: u64,
}
pub struct L1VoteStakes {
    votes: Map<u64>,
    factor: f64,
}
mod codecs {
    use super::*;
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn put_stakes(w: &mut Writer, r: Rows<Stake>) -> Result<(), Error>;
        safe fn put_hv(w: &mut Writer, r: &BTreeSet<[u8; 20]>) -> Result<(), Error>;
        safe fn put_users(w: &mut Writer, r: Rows<Map<UserDelegation>>) -> Result<(), Error>;
        safe fn put_states(w: &mut Writer, r: Rows<State>) -> Result<(), Error>;
        safe fn put_epochs(w: &mut Writer, r: Rows<[u64; 3]>) -> Result<(), Error>;
        safe fn put_votes(w: &mut Writer, r: Rows<u64>) -> Result<(), Error>;

    }

    // Inspect the caller's typed iterator. The test trace replaces nested encodings.
    #[cfg(test)]
    fn trace<V>(w: &mut Writer, rows: Rows<V>) -> Result<(), Error> {
        let n = match rows.0 {
            It::Ring(r) => r.len(),
            It::Tree(r) => r.len(),
        };
        rmp::encode::write_uint(w.buf, n as u64)?;
        Ok(())
    }
    #[cfg(test)]
    use trace as put_users;
    #[cfg(test)]
    use trace as put_states;
    #[cfg(test)]
    use trace as put_epochs;
    #[cfg(test)]
    use trace as put_votes;
    #[cfg(test)]
    use trace as put_stakes;

    #[cfg(test)]
    fn put_hv(w: &mut Writer, validators: &BTreeSet<[u8; 20]>) -> Result<(), Error> {
        rmp::encode::write_uint(w.buf, validators.len() as u64)?;
        Ok(())
    }

    #[inline(never)]
    pub fn stakes(w: &mut Writer, r: Rows<Stake>) -> Result<(), Error> {
        put_stakes(w, r)
    }
    #[inline(never)]
    pub fn hv(w: &mut Writer, r: &BTreeSet<[u8; 20]>) -> Result<(), Error> {
        put_hv(w, r)
    }
    #[inline(never)]
    pub fn users(w: &mut Writer, r: Rows<Map<UserDelegation>>) -> Result<(), Error> {
        put_users(w, r)
    }
    #[inline(never)]
    pub fn states(w: &mut Writer, r: Rows<State>) -> Result<(), Error> {
        put_states(w, r)
    }
    #[inline(never)]
    pub fn epochs(w: &mut Writer, r: Rows<[u64; 3]>) -> Result<(), Error> {
        put_epochs(w, r)
    }
    #[inline(never)]
    pub fn votes(w: &mut Writer, r: Rows<u64>) -> Result<(), Error> {
        put_votes(w, r)
    }
    #[inline(never)]
    pub fn factor(w: &mut Writer, f: f64) -> Result<(), Error> {
        rmp::encode::write_f64(w.buf, f)?;
        Ok(())
    }
}
impl Writer<'_> {
    #[inline(always)]
    fn send<T>(
        &mut self,
        k: &str,
        n: T,
        write: impl FnOnce(&mut Self, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.named as u8 == 1 {
            key(self, k)?;
        }
        write(self, n)
    }
    #[inline(always)]
    fn send_if_named<T>(
        &mut self,
        k: &str,
        n: T,
        write: impl FnOnce(&mut Self, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.named {
            key(self, k)?;
        }
        write(self, n)
    }
}
#[no_mangle]
pub fn delegations(row: &Delegations, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(2)?;
    s.send("user_to_delegations", &row.users, |w, x| {
        codecs::users(w, x.rows())
    })?;
    s.send("validator_to_state", &row.validators, |w, x| {
        codecs::states(w, x.rows())
    })?;
    Ok(())
}
#[no_mangle]
pub fn state(row: &State, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(2)?;
    s.field("total_delegated", &row.total)?;
    s.send("delegator_to_epoch_delegation", &row.amounts, |w, x| {
        codecs::epochs(w, x.rows())
    })?;
    Ok(())
}
#[no_mangle]
pub fn vote_stakes(row: &L1VoteStakes, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(2)?;
    s.send("vas", &row.votes, |w, x| codecs::votes(w, x.rows()))?;
    s.send("qsf", row.factor, |w, f| codecs::factor(w, f))?;
    Ok(())
}

use std::collections::BTreeSet;
#[repr(C)]
pub struct CValidatorStakes {
    max_n_validators: Option<usize>,
    validator_to_stake: Map<Stake>,
    hv: BTreeSet<[u8; 20]>,
}
#[no_mangle]
pub fn validator_stakes(row: &CValidatorStakes, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(3)?;
    s.send_if_named("max_n_validators", &row.max_n_validators, |w, n| {
        if let Some(n) = n {
            uint(w, *n as u64)?;
        } else {
            rmp::encode::write_nil(&mut Fallible(w.buf))
                .map_err(ValueWriteError::InvalidMarkerWrite)?;
        }
        Ok(())
    })?;
    s.send("validator_to_stake", &row.validator_to_stake, |w, x| {
        codecs::stakes(w, x.rows())
    })?;
    s.send("hv", &row.hv, |w, x| codecs::hv(w, x))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stake_wire_order_and_widths() {
        for (effective, target, values) in [
            (0, 127, vec![0, 127]),
            (128, 256, vec![0xcc, 128, 0xcd, 1, 0]),
            (
                u64::MAX,
                0,
                vec![0xcf, 255, 255, 255, 255, 255, 255, 255, 255, 0],
            ),
        ] {
            let item = Stake { effective, target };
            for named in [false, true] {
                let mut out = Vec::new();
                let mut writer = Writer {
                    buf: &mut out,
                    prefix: [0; 3],
                    named,
                };
                stake(&item, &mut writer).unwrap();
                let mut want = vec![if named { 0x82 } else { 0x92 }];
                if named {
                    want.extend([0xa1, b'e']);
                }
                let split = match effective {
                    0 => 1,
                    128 => 2,
                    _ => 9,
                };
                want.extend(&values[..split]);
                if named {
                    want.extend([0xa1, b't']);
                }
                want.extend(&values[split..]);
                assert_eq!(out, want);
                for cap in 0..=want.len() {
                    let mut owned_writer = OwnedWriter {
                        buf: Vec::with_capacity(cap),
                        prefix: [0; 3],
                        named,
                    };
                    owned(&item, &mut owned_writer).unwrap();
                    assert_eq!(owned_writer.buf, want);
                }
            }
        }
    }

    #[test]
    fn delegation_time_precedes_wei() {
        let row = UserDelegation {
            wei: 256,
            time: Time([1, 2, 3]),
        };
        for (named, expected) in [
            (false, vec![0x92, 0xc0, 0xcd, 1, 0]),
            (true, vec![0x82, 0xa1, b't', 0xc0, 0xa1, b'w', 0xcd, 1, 0]),
        ] {
            let mut out = Vec::new();
            timed(
                &row,
                &mut Writer {
                    buf: &mut out,
                    prefix: [0; 3],
                    named,
                },
            )
            .unwrap();
            assert_eq!(out, expected);
            let mut writer = OwnedWriter {
                buf: vec![],
                prefix: [0; 3],
                named,
            };
            owned_timed(&row, &mut writer).unwrap();
            assert_eq!(writer.buf, expected);
        }
    }

    #[test]
    fn owned_state_order_and_lengths() {
        for amounts in [
            Map::Tree(BTreeMap::from([([1; 20], [0; 3])])),
            Map::Ring(VecDeque::from([([2; 20], [1; 3])])),
        ] {
            let row = State {
                amounts,
                total: 128,
            };
            for named in [false, true] {
                let mut expected = vec![if named { 0x82 } else { 0x92 }];
                if named {
                    expected.push(0xaf);
                    expected.extend(b"total_delegated");
                }
                expected.extend([0xcc, 128]);
                if named {
                    expected.push(0xbd);
                    expected.extend(b"delegator_to_epoch_delegation");
                }
                expected.push(1);
                let mut writer = OwnedWriter {
                    buf: vec![],
                    prefix: [0; 3],
                    named,
                };
                owned_state(&row, &mut writer).unwrap();
                assert_eq!(writer.buf, expected);
            }
        }
    }

    #[test]
    fn nested_map_order_and_widths() {
        assert_eq!(std::mem::size_of::<([u8; 20], Map<UserDelegation>)>(), 56);
        assert_eq!(std::mem::size_of::<([u8; 20], State)>(), 64);
        assert_eq!(std::mem::size_of::<([u8; 20], [u64; 3])>(), 48);
        assert_eq!(std::mem::size_of::<([u8; 20], u64)>(), 32);
        let state_row = State {
            amounts: Map::Tree(BTreeMap::from([([1; 20], [0; 3])])),
            total: 127,
        };
        let mut out = Vec::new();
        let mut w = Writer {
            buf: &mut out,
            prefix: [0; 3],
            named: false,
        };
        state(&state_row, &mut w).unwrap();
        let row = Delegations {
            users: Map::Tree(BTreeMap::new()),
            validators: Map::Ring(VecDeque::from([([1; 20], state_row)])),
        };
        delegations(&row, &mut w).unwrap();
        assert_eq!(out, [0x92, 127, 1, 0x92, 0, 1]);
    }
    #[test]
    fn optional_validator_count_and_collection_order() {
        assert_eq!(std::mem::size_of::<([u8; 20], Stake)>(), 40);
        for (limit, encoded) in [
            (None, vec![0xc0]),
            (Some(0), vec![0]),
            (Some(128), vec![0xcc, 128]),
        ] {
            for named in [false, true] {
                let row = CValidatorStakes {
                    max_n_validators: limit,
                    validator_to_stake: Map::Ring(VecDeque::from([(
                        [1; 20],
                        Stake {
                            effective: 1,
                            target: 2,
                        },
                    )])),
                    hv: BTreeSet::from([[2; 20], [3; 20]]),
                };
                let mut out = Vec::with_capacity(1);
                validator_stakes(
                    &row,
                    &mut Writer {
                        buf: &mut out,
                        prefix: [0; 3],
                        named,
                    },
                )
                .unwrap();
                let mut want = vec![if named { 0x83 } else { 0x93 }];
                if named {
                    want.extend(b"\xb0max_n_validators");
                }
                want.extend(encoded.iter());
                if named {
                    want.extend(b"\xb2validator_to_stake");
                }
                want.push(1);
                if named {
                    want.extend(b"\xa2hv");
                }
                want.push(2);
                let mut writer = OwnedWriter {
                    buf: Vec::new(),
                    prefix: [0; 3],
                    named,
                };
                owned_parent(&row, &mut writer).unwrap();
                assert_eq!(writer.buf, want);
                assert_eq!(out, want);
            }
        }
    }

    #[test]
    fn named_vote_factor() {
        let row = L1VoteStakes {
            votes: Map::Ring(VecDeque::from([([2; 20], 8), ([3; 20], 9)])),
            factor: 0.5,
        };
        let mut out = Vec::new();
        vote_stakes(
            &row,
            &mut Writer {
                buf: &mut out,
                prefix: [0; 3],
                named: true,
            },
        )
        .unwrap();
        let mut want = b"\x82\xa3vas\x02\xa3qsf\xcb".to_vec();
        want.extend(0.5f64.to_be_bytes());
        let mut writer = OwnedWriter {
            buf: Vec::new(),
            prefix: [0; 3],
            named: true,
        };
        owned_vote(&row, &mut writer).unwrap();
        assert_eq!(writer.buf, want);
        writer.buf.clear();
        writer.named = false;
        owned_vote(&row, &mut writer).unwrap();
        let mut compact = vec![0x92, 2, 0xcb];
        compact.extend(0.5f64.to_be_bytes());
        assert_eq!(writer.buf, compact);
        assert_eq!(out, want);
    }
}

// The nil path can return an allocation error before appending the marker.
struct Fallible<'a>(&'a mut Vec<u8>);
impl std::io::Write for Fallible<'_> {
    #[inline]
    fn write(&mut self, src: &[u8]) -> std::io::Result<usize> {
        self.write_all(src)?;
        Ok(src.len())
    }
    #[inline]
    fn write_all(&mut self, src: &[u8]) -> std::io::Result<()> {
        self.0
            .try_reserve(src.len())
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(src);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[repr(C)]
pub struct OwnedWriter {
    buf: Vec<u8>,
    prefix: [u8; 3],
    named: bool,
}

mod owned_wire {
    use super::*;
    pub fn short_key(b: &mut Vec<u8>, k: &str) -> Result<(), Error> {
        rmp::encode::write_str(b, k)?;
        Ok(())
    }
    #[inline(never)]
    pub fn uint(w: &mut OwnedWriter, n: u64) -> Header {
        rmp::encode::write_uint(&mut w.buf, n)
    }
}
use owned_wire::short_key;
impl OwnedWriter {
    #[inline(always)]
    fn send<T>(
        &mut self,
        k: &str,
        n: T,
        write: impl FnOnce(&mut Self, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.named as u8 == 1 {
            short_key(&mut self.buf, k)?;
        }
        write(self, n)
    }
    #[inline(always)]
    fn send_if_named<T>(
        &mut self,
        k: &str,
        n: T,
        write: impl FnOnce(&mut Self, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.named {
            short_key(&mut self.buf, k)?;
        }
        write(self, n)
    }
    fn start(&mut self, n: u32) -> Result<&mut Self, Error> {
        if self.named {
            rmp::encode::write_map_len(&mut self.buf, n)?;
        } else {
            rmp::encode::write_array_len(&mut self.buf, n)?;
        }
        Ok(self)
    }
    #[inline(always)]
    fn field(&mut self, k: &str, n: &u64) -> Result<(), Error> {
        if self.named as u8 == 1 {
            short_key(&mut self.buf, k)?;
        }
        owned_wire::uint(self, *n)?;
        Ok(())
    }
}

#[no_mangle]
pub fn owned(row: &Stake, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(2)?;
    s.field("e", &row.effective)?;
    s.field("t", &row.target)?;
    Ok(())
}
#[cfg(test)]
fn trace_rows<V>(w: &mut OwnedWriter, rows: Rows<V>) -> Result<(), Error> {
    let len = match rows.0 {
        It::Tree(r) => r.len(),
        It::Ring(r) => r.len(),
    };
    rmp::encode::write_uint(&mut w.buf, len as u64)?;
    Ok(())
}
mod owned_codecs {
    #[cfg(test)]
    use super::trace_rows as write_stakes;
    #[cfg(test)]
    fn write_hv(w: &mut OwnedWriter, hv: &BTreeSet<[u8; 20]>) -> Result<(), Error> {
        rmp::encode::write_uint(&mut w.buf, hv.len() as u64)?;
        Ok(())
    }

    use super::*;
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn write_stakes(w: &mut OwnedWriter, rows: Rows<Stake>) -> Result<(), Error>;
        safe fn write_hv(w: &mut OwnedWriter, hv: &BTreeSet<[u8; 20]>) -> Result<(), Error>;
    }
    #[inline(never)]
    pub fn stakes(w: &mut OwnedWriter, rows: Rows<Stake>) -> Result<(), Error> {
        write_stakes(w, rows)
    }
    #[inline(never)]
    pub fn hv(w: &mut OwnedWriter, hv: &BTreeSet<[u8; 20]>) -> Result<(), Error> {
        write_hv(w, hv)
    }
}
#[no_mangle]
pub fn owned_parent(row: &CValidatorStakes, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(3)?;
    s.send_if_named("max_n_validators", &row.max_n_validators, |s, n| {
        if let Some(n) = n {
            owned_wire::uint(s, *n as u64)?;
        } else {
            rmp::encode::write_nil(&mut s.buf).map_err(ValueWriteError::InvalidMarkerWrite)?;
        }
        Ok(())
    })?;
    s.send("validator_to_stake", &row.validator_to_stake, |s, x| {
        owned_codecs::stakes(s, x.rows())
    })?;
    s.send("hv", &row.hv, |s, x| owned_codecs::hv(s, x))?;
    Ok(())
}
mod owned_votes {
    #[cfg(test)]
    use super::trace_rows as write_votes;
    use super::*;
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn write_votes(w: &mut OwnedWriter, rows: Rows<u64>) -> Result<(), Error>;
    }
    #[inline(never)]
    pub fn votes(w: &mut OwnedWriter, rows: Rows<u64>) -> Result<(), Error> {
        write_votes(w, rows)
    }
}
#[no_mangle]
pub fn owned_vote(row: &L1VoteStakes, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(2)?;
    s.send("vas", &row.votes, |s, x| owned_votes::votes(s, x.rows()))?;
    s.send_if_named("qsf", row.factor, |s, x| {
        rmp::encode::write_f64(&mut s.buf, x)?;
        Ok(())
    })?;
    Ok(())
}

#[repr(C)]
pub struct EpochDelegation {
    pub current: u64,
    pub lazy_min: u64,
    pub lazy_epoch_round: u64,
}

#[no_mangle]
pub fn epoch(row: &EpochDelegation, w: &mut Writer) -> Result<(), Error> {
    let s = w.start(3)?;
    s.field("c", &row.current)?;
    s.field("m", &row.lazy_min)?;
    s.field("e", &row.lazy_epoch_round)?;
    Ok(())
}

#[no_mangle]
pub fn owned_epoch(row: &EpochDelegation, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(3)?;
    s.field("c", &row.current)?;
    s.field("m", &row.lazy_min)?;
    s.field("e", &row.lazy_epoch_round)?;
    Ok(())
}

#[cfg(test)]
#[test]
fn epoch_delegation_keys_and_unsigned_boundaries() {
    let row = EpochDelegation {
        current: 127,
        lazy_min: 128,
        lazy_epoch_round: u64::MAX,
    };
    for named in [false, true] {
        let mut expected = if named {
            vec![
                0x83, 0xa1, b'c', 127, 0xa1, b'm', 0xcc, 128, 0xa1, b'e', 0xcf,
            ]
        } else {
            vec![0x93, 127, 0xcc, 128, 0xcf]
        };
        expected.extend([0xff; 8]);
        let mut buf = vec![];
        epoch(
            &row,
            &mut Writer {
                buf: &mut buf,
                prefix: [0; 3],
                named,
            },
        )
        .unwrap();
        assert_eq!(buf, expected);
        for capacity in 0..=expected.len() {
            let mut writer = OwnedWriter {
                buf: Vec::with_capacity(capacity),
                prefix: [0; 3],
                named,
            };
            owned_epoch(&row, &mut writer).unwrap();
            assert_eq!(writer.buf, expected);
        }
    }
}

mod owned_nested {
    use super::*;
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn write_epochs(w: &mut OwnedWriter, rows: Rows<[u64; 3]>) -> Result<(), Error>;
        safe fn write_owned_time(w: &mut OwnedWriter, name: &str, time: &Time)
            -> Result<(), Error>;
    }
    #[cfg(test)]
    use super::trace_rows as write_epochs;
    #[inline(never)]
    pub fn epochs(w: &mut OwnedWriter, rows: Rows<[u64; 3]>) -> Result<(), Error> {
        write_epochs(w, rows)
    }
    #[inline(never)]
    pub fn newtype(w: &mut OwnedWriter, name: &str, time: &Time) -> Result<(), Error> {
        #[cfg(not(test))]
        {
            write_owned_time(w, name, time)
        }
        #[cfg(test)]
        {
            assert_eq!(name, "Time");
            assert_eq!(time.0, [1, 2, 3]);
            rmp::encode::write_nil(&mut w.buf).unwrap();
            Ok(())
        }
    }
}

#[no_mangle]
pub fn owned_state(row: &State, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(2)?;
    s.field("total_delegated", &row.total)?;
    s.send("delegator_to_epoch_delegation", &row.amounts, |w, x| {
        owned_nested::epochs(w, x.rows())
    })?;
    Ok(())
}

#[no_mangle]
pub fn owned_timed(row: &UserDelegation, w: &mut OwnedWriter) -> Result<(), Error> {
    let s = w.start(2)?;
    s.send("t", &row.time, |w, x| owned_nested::newtype(w, "Time", x))?;
    s.field("w", &row.wei)?;
    Ok(())
}
