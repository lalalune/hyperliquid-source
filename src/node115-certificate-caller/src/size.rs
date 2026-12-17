//! Size pass for normalized certificate fields. On overflow, leave the
//! counter at the last successful store and report None at the host boundary.
use super::{Signature, TimeoutRow};

struct Counter<'a>(&'a mut u64);

impl Counter<'_> {
    fn add(&mut self, bytes: u64) -> Option<()> {
        *self.0 = self.0.checked_add(bytes)?;
        Some(())
    }

    fn integer(&mut self, value: u64) -> Option<()> {
        self.add(1)?;
        match value {
            0..=250 => Some(()),
            251..=65535 => self.add(2),
            65536..=4294967295 => self.add(4),
            _ => self.add(8),
        }
    }

    fn signature(&mut self, signature: &Signature) -> Option<()> {
        for word in signature[..64].chunks_exact(8) {
            self.integer(u64::from_le_bytes(word.try_into().unwrap()))?;
        }
        self.add(1)
    }

    fn timeouts(&mut self, rows: &[TimeoutRow]) -> Option<()> {
        self.integer(rows.len() as u64)?;
        for row in rows {
            self.add(20)?;
            self.integer(row.value)?;
            self.signature(&row.signature)?;
        }
        Some(())
    }
}

/// Count the timeout collection including its length prefix, in writer order.
/// None marks the native overflow branch. Earlier counter updates survive.
pub fn count_timeout_bytes(counter: &mut u64, rows: &[TimeoutRow]) -> Option<()> {
    Counter(counter).timeouts(rows)
}

impl Counter<'_> {
    fn certificate(&mut self, cert: &super::Certificate) -> Option<()> {
        use node115_nested_certificate_decision::sigmap::SigMap;
        for value in [cert.pair[0], cert.pair[1], cert.f30, cert.f38, cert.f40] {
            self.integer(value)?;
        }
        self.add(32)?;
        self.integer(cert.sigs.len() as u64)?;
        let mut entry = |sig: &Signature| {
            self.add(20)?;
            self.signature(sig)
        };
        match &cert.sigs {
            SigMap::Tree(map) => map.values().try_for_each(entry),
            SigMap::Ring { rows, head, len } => {
                if *len == 0 {
                    return Some(());
                }
                if *len > rows.len() || *head >= rows.len() {
                    return None;
                }
                rows[*head..]
                    .iter()
                    .chain(&rows[..*head])
                    .take(*len)
                    .try_for_each(|row| entry(&row.sig))
            }
        }
    }
}

/// Size the full variant-zero wire representation before allocating it.
/// None covers an invalid live ring, counter overflow or a signed-size failure.
pub fn variant_zero_size(block: &super::Block) -> Option<usize> {
    use super::Parent;
    let mut total = 1; // Variant byte already counted by 0x5823ddf.
    let mut size = Counter(&mut total);
    size.add(20)?;
    size.integer(block.hashes.len() as u64)?;
    size.add((block.hashes.len() as u64).checked_mul(32)?)?;
    let secs = block.timestamp.seconds;
    size.integer(((secs as u64) << 1) ^ ((secs >> 63) as u64))?;
    size.integer(block.timestamp.nanos.into())?;
    size.add(1)?; // Both parent discriminators fit one byte.
    match &block.parent {
        Parent::Simple(cert) => size.certificate(cert)?,
        Parent::Composite {
            primary,
            round,
            timeout_rows,
            optional,
        } => {
            size.integer(*round)?;
            size.certificate(primary)?;
            size.timeouts(timeout_rows)?;
            size.add(1)?;
            if let Some(cert) = optional {
                size.certificate(cert)?;
            }
        }
    }
    isize::try_from(total).ok().map(|n| n as usize)
}
