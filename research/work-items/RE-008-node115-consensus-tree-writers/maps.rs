// RE-008, node #115. The length is read before taking the writer borrow.
// These specializations use the same signature views as the queue writers.
#[inline(never)]
fn encode_round<E: Encoder>(value: &(u64, Signature), writer: &mut E) -> Result<(), EncodeError> {
    value.encode(writer)
}

impl Encode for BTreeMap<[u8; 20], Signature> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for (key, signature) in self {
            e.enc_addr20(key)?;
            signature.encode(e)?;
        }
        Ok(())
    }
}

impl Encode for BTreeMap<[u8; 20], (u64, Signature)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for (key, value) in self {
            e.enc_addr20(key)?;
            encode_round(value, e)?;
        }
        Ok(())
    }
}

type Votes = BTreeMap<[u8; 20], Signature>;
type TimedVotes = BTreeMap<[u8; 20], (u64, Signature)>;

pub fn cert_write(tree: &Votes, e: &mut EncVec) -> Result<(), EncodeError> {
    tree.encode(e)
}
pub fn cert_count(tree: &Votes, e: &mut EncSize) -> Result<(), EncodeError> {
    tree.encode(e)
}
pub fn cert_ref(tree: &Votes, e: &mut RefCount) -> Result<(), EncodeError> {
    tree.encode(e)
}
pub fn timeout_write(tree: &TimedVotes, e: &mut EncVec) -> Result<(), EncodeError> {
    tree.encode(e)
}
pub fn timeout_count(tree: &TimedVotes, e: &mut EncSize) -> Result<(), EncodeError> {
    tree.encode(e)
}
pub fn timeout_ref(tree: &TimedVotes, e: &mut RefCount) -> Result<(), EncodeError> {
    tree.encode(e)
}

// Retain all ten specializations for comparison, including unequal ones.
#[cfg(not(test))]
fn main() {
    std::hint::black_box((
        write_tree as *const (),
        count_tree as *const (),
        write_set as *const (),
        count_set as *const (),
        cert_write as *const (),
        cert_count as *const (),
        cert_ref as *const (),
        timeout_write as *const (),
        timeout_count as *const (),
        timeout_ref as *const (),
    ));
}

#[cfg(test)]
mod map_cases;
