// SPDX-License-Identifier: MIT
// #3912. The caller and the two special encoders share this 112-byte result.
impl From<rmp_serde::encode::Error> for Status {
    #[inline(always)]
    fn from(error: rmp_serde::encode::Error) -> Self {
        Self::Message(error)
    }
}

type Output = Result<Vec<u8>, Status>;

#[inline(always)]
fn complete(result: Output) -> Output {
    result
}

#[inline(never)]
pub fn envelope(action: &Action) -> Output {
    // Preserve the ownership boundaries of the complete result and encoded bytes.
    complete((|| -> Output {
        Ok(match special(action)? {
            Some(bytes) => bytes,
            None => [vec![0], rmp_serde::to_vec(action).map(std::convert::identity)?].concat(),
        })
    })())
}

fn main() {
    std::hint::black_box(<[Vec<u8>]>::concat::<u8> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<[Vec<u8>; 2]> as *const ());
    std::hint::black_box(envelope as *const ());
    std::hint::black_box(encode_compact as *const ());
}
