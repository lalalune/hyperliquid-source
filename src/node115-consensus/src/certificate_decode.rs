//! Logical #115 QC and TC prefix readers (0x5968d20, 0x5968f10). The input may be followed by
//! another field. All exits expose the same reader position and byte budget.
use crate::{
    Certificate, SignatureReadError as Error, TcSignatureEntry, VerifiableTimeoutCertificate,
    certificate_long_sort::{QcRow, TcRow, normalize_qc, normalize_tc},
    decode_signature_prefix,
    nested_certificate::sigmap::{Address, SigMap, Signature},
};
use node115_u64_reader_state::Reader;

#[derive(Debug, Eq, PartialEq)]
pub struct CertificateRead<'a> {
    pub result: Result<Certificate, Error>,
    pub remaining: &'a [u8],
    pub charged: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct TimeoutCertificateRead<'a> {
    pub result: Result<VerifiableTimeoutCertificate, Error>,
    pub remaining: &'a [u8],
    pub charged: u64,
}

struct Cursor<'a> {
    input: &'a [u8],
    limit: Option<u64>,
    charged: u64,
}

impl Cursor<'_> {
    fn word(&mut self) -> Result<u64, Error> {
        let mut reader = Reader::new(self.input, self.limit, self.charged);
        let result = reader.read_u64();
        self.input = reader.remaining();
        self.charged = reader.charged();
        result
    }

    fn claim(&mut self, count: u64) -> Result<(), Error> {
        if let Some(limit) = self.limit {
            self.charged = self.charged.checked_add(count).ok_or(Error::Limit)?;
            if self.charged > limit {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.claim(N as u64)?;
        let Some((bytes, rest)) = self.input.split_first_chunk::<N>() else {
            return Err(Error::UnexpectedEnd {
                additional: (N - self.input.len()) as u64,
            });
        };
        self.input = rest;
        Ok(*bytes)
    }

    fn signature(&mut self) -> Result<Signature, Error> {
        let read = decode_signature_prefix(self.input, self.limit, self.charged);
        self.input = read.remaining;
        self.charged = read.charged;
        read.result
    }

    // 0x5825e60 and 0x58258f0 charge native storage before reading any
    // rows, then refund one stride immediately before each row callback.
    fn rows<T>(
        &mut self,
        stride: u64,
        read: impl Fn(&mut Self, Address) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let count = self.word()?;
        if self.limit.is_some() {
            self.claim(count.checked_mul(stride).ok_or(Error::Limit)?)?;
        }
        // No allocation based on an unchecked wire length. Grow only as
        // rows finish. Allocator failure and native capacity are out of scope.
        let mut rows = Vec::new();
        for _ in 0..count {
            if self.limit.is_some() {
                self.charged -= stride;
            }
            let key = self.fixed::<20>()?;
            rows.push(read(self, key)?);
        }
        Ok(rows)
    }

    fn voters(&mut self) -> Result<SigMap, Error> {
        let rows = self.rows(96, |cursor, key| {
            let mut tail = [0; 76];
            tail[4..69].copy_from_slice(&cursor.signature()?);
            Ok(QcRow { key, tail })
        })?;
        Ok(SigMap::from_normalized(&normalize_qc(&rows)))
    }

    fn certificate(&mut self) -> Result<Certificate, Error> {
        Ok(Certificate {
            pair: [self.word()?, self.word()?],
            f30: self.word()?,
            f38: self.word()?,
            f40: self.word()?,
            hash: self.fixed::<32>()?,
            sigs: self.voters()?,
        })
    }

    fn timeout(&mut self) -> Result<VerifiableTimeoutCertificate, Error> {
        let round = self.word()?;
        let high_qc = self.certificate()?;
        // 0x5820c70 consumes the signer before 0x542c290 decodes the
        // round, two limb groups and recovery byte. Padding is off wire.
        let rows = self.rows(104, |cursor, key| {
            let mut tail = [0; 84];
            tail[4..12].copy_from_slice(&cursor.word()?.to_le_bytes());
            tail[12..77].copy_from_slice(&cursor.signature()?);
            Ok(TcRow { key, tail })
        })?;
        let signatures = normalize_tc(&rows)
            .rows
            .into_iter()
            .map(|row| TcSignatureEntry {
                signer: row.key,
                high_qc_round: u64::from_le_bytes(row.tail[4..12].try_into().unwrap()),
                signature: row.tail[12..77].try_into().unwrap(),
            })
            .collect();
        Ok(VerifiableTimeoutCertificate {
            high_qc,
            round,
            signatures,
        })
    }
}

/// Read a timeout certificate up to the following optional QC tag.
/// The last complete vote for each signer wins. Use
/// [`crate::verify_timeout_certificate`] for quorum and signature checks.
pub fn decode_timeout_certificate_prefix(
    input: &[u8],
    limit: Option<u64>,
    charged: u64,
) -> TimeoutCertificateRead<'_> {
    let mut cursor = Cursor {
        input,
        limit,
        charged,
    };
    let result = cursor.timeout();
    TimeoutCertificateRead {
        result,
        remaining: cursor.input,
        charged: cursor.charged,
    }
}

/// Decode one quorum certificate, retaining the last row for each voter.
/// The budget counts logical reads. Signatures and stake are checked separately
/// by [`crate::verify_certificate`].
pub fn decode_certificate_prefix(
    input: &[u8],
    limit: Option<u64>,
    charged: u64,
) -> CertificateRead<'_> {
    let mut cursor = Cursor {
        input,
        limit,
        charged,
    };
    let result = cursor.certificate();
    CertificateRead {
        result,
        remaining: cursor.input,
        charged: cursor.charged,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum OptionalCertificateError {
    Read(Error),
    /// UnexpectedVariant for Option<node::consensus::types::Qc>, permitted range 0..=1.
    InvalidTag(u8),
}

#[derive(Debug, Eq, PartialEq)]
pub struct OptionalCertificateRead<'a> {
    pub result: Result<Option<Certificate>, OptionalCertificateError>,
    pub remaining: &'a [u8],
    pub charged: u64,
}

/// Read the optional last certificate in a composite parent. At 0x4e05180
/// the tag is one raw byte. A bad tag is consumed before reporting the error.
pub fn decode_optional_certificate_prefix(
    input: &[u8],
    limit: Option<u64>,
    charged: u64,
) -> OptionalCertificateRead<'_> {
    use OptionalCertificateError::{InvalidTag, Read};
    let mut cursor = Cursor {
        input,
        limit,
        charged,
    };
    let result = match cursor.fixed::<1>() {
        Err(err) => Err(Read(err)),
        Ok([0]) => Ok(None),
        Ok([1]) => cursor.certificate().map(Some).map_err(Read),
        Ok([other]) => Err(InvalidTag(other)),
    };
    OptionalCertificateRead {
        result,
        remaining: cursor.input,
        charged: cursor.charged,
    }
}
