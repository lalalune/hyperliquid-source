pub mod timeout {
    use super::*;
    use support::Timed;
    type Row = ([u8; 20], Timed);
    pub enum TimedVotes {
        Small(VecDeque<Row>),
        Large(BTreeMap<[u8; 20], Timed>),
    }

    #[inline(never)]
    fn row<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
        let addr = decode_u8_array(d)?;
        Ok((
            addr,
            Timed(u64::decode(d)?, limbs(d)?, limbs(d)?, u8::decode(d)?),
        ))
    }
    pub mod vecs {
        use super::*;
        #[inline(never)]
        pub fn read_vec<R: Reader>(
            d: &mut DecoderImpl<R, Configuration>,
            read: fn(&mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError>,
        ) -> Result<Vec<Row>, DecodeError> {
            let n = usize::decode(d)?;
            let stride = std::mem::size_of::<Row>();
            if d.config.limit().is_some() {
                d.claim_bytes_read(n.checked_mul(stride).ok_or(DecodeError::LimitExceeded)?)?;
            }
            let mut rows = Vec::with_capacity(n.min((1 << 20) / stride));
            for _ in 0..n {
                if d.config.limit().is_some() {
                    d.bytes_read -= stride;
                }

                rows.push(read(d)?);
            }
            Ok(rows)
        }
    }
    use self::vecs::read_vec;
    pub mod maps {
        use super::*;
        impl Decode for TimedVotes {
            fn decode<R: Reader>(
                d: &mut DecoderImpl<R, Configuration>,
            ) -> Result<Self, DecodeError> {
                Ok(Self::from_vec(read_vec(d, row)?))
            }
        }
        impl TimedVotes {
            fn from_vec(mut rows: Vec<Row>) -> Self {
                rows.sort_by(support::cmp_key);
                rows.dedup_by(|a, b| {
                    if a.0 != b.0 {
                        return false;
                    }
                    std::mem::swap(a, b);
                    true
                });
                Self::sorted_unique(rows)
            }

            fn sorted_unique(rows: Vec<Row>) -> Self {
                if rows.len() > 64 {
                    Self::Large(rows.into_iter().collect())
                } else {
                    let mut small = VecDeque::from(rows);
                    small.shrink_to_fit();
                    Self::Small(small)
                }
            }
        }
    }
    pub struct Timeout(pub u64, pub RecordQc, pub TimedVotes);
    impl Decode for Timeout {
        #[inline(never)]
        fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
            Ok(Self(
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
            ))
        }
    }
}
fn main() {
    // Force a second iterator consumer so the QC cleanup shares dying_next.
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<[u8; 20], Vote> as Iterator>::next as *const (),
    );
    std::hint::black_box(timeout::Timeout::decode::<SliceReader<'static>> as *const ());
    std::hint::black_box(timeout::vecs::read_vec::<SliceReader> as *const ());
    std::hint::black_box(read_vec::<SliceReader> as *const ());
    std::hint::black_box(host_sort as *const ());
    std::hint::black_box(support::host_timed as *const ());
}
