// RE-008, #115. Appended to the pinned QC comparison unit.
type Timed = (Address, (u64, Signature));

#[derive(Debug)]
pub struct Timeout {
    pub round: u64,
    pub high_qc: Qc,
    pub signers: Signers,
}

#[derive(Debug)]
pub enum Signers {
    Ring(VecDeque<Timed>),
    Tree(BTreeMap<Address, (u64, Signature)>),
}

const _: () = {
    assert!(std::mem::size_of::<Timed>() == 104);
    assert!(std::mem::offset_of!(Timed, 1.0) == 24);
    assert!(std::mem::offset_of!(Timed, 1.1) == 32);
};

#[inline(never)]
fn timed_value(d: &mut Decoder<'_>) -> Result<(u64, Signature), DecodeError> {
    let round = u64::decode(d)?;
    let r = limbs::decode(d)?;
    let s = limbs::decode(d)?;
    d.claim_bytes_read(1)?;
    let mut recovery = [0];
    d.reader.read(&mut recovery)?;
    Ok((
        round,
        Signature {
            r,
            s,
            v: recovery[0],
        },
    ))
}

#[inline(never)]
fn timed_row(d: &mut Decoder<'_>) -> Result<Timed, DecodeError> {
    d.claim_bytes_read(20)?;
    let mut key = [0; 20];
    d.reader.read(&mut key)?;
    Ok((key, timed_value(d)?))
}

#[inline(never)]
fn timed_vector(
    d: &mut Decoder<'_>,
    read: fn(&mut Decoder<'_>) -> Result<Timed, DecodeError>,
) -> Result<Vec<Timed>, DecodeError> {
    let len = u64::decode(d)? as usize;
    let stride = std::mem::size_of::<Timed>();
    if d.config.limit().is_some() {
        d.claim_bytes_read(len.checked_mul(stride).ok_or(DecodeError::LimitExceeded)?)?;
    }
    let mut rows = Vec::with_capacity(len.min(0x2762));
    for _ in 0..len {
        if d.config.limit().is_some() {
            d.bytes_read -= stride;
        }
        rows.push(read(d)?);
    }
    Ok(rows)
}

#[inline(never)]
fn from_rows(rows: Vec<Timed>) -> Signers {
    let mut signers = BTreeMap::new();
    for (key, pair) in rows {
        signers.insert(key, pair);
    }
    if signers.len() <= 64 {
        Signers::Ring(signers.into_iter().collect())
    } else {
        Signers::Tree(signers)
    }
}

pub fn timeout(d: &mut Decoder<'_>) -> Result<Timeout, DecodeError> {
    let round = u64::decode(d)?;
    let high_qc = decode(d)?;
    let rows = timed_vector(d, timed_row)?;
    let signers = from_rows(rows);
    Ok(Timeout {
        round,
        high_qc,
        signers,
    })
}
