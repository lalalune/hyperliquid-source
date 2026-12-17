//! RE-008, #115 certificate voter rows after sorting by signer.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The remaining bytes move together. No typed signature or round is assumed.
#[repr(C, align(8))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Voter<const N: usize> {
    signer: [u8; 20],
    payload: [u8; N],
}

/// Only consecutive equal keys coalesce. Vec drops the later slot on true.
#[inline(never)]
fn compact<const N: usize>(rows: &mut Vec<Voter<N>>) {
    rows.dedup_by(|later, kept| {
        let same = later.signer == kept.signer;
        if same {
            std::mem::swap(later, kept);
        }
        same
    });
}

fn main() {
    std::hint::black_box(compact::<76> as fn(_));
    std::hint::black_box(compact::<84> as fn(_));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise<const N: usize>(stride: usize) {
        assert_eq!(size_of::<Voter<N>>(), stride);
        assert_eq!(align_of::<Voter<N>>(), 8);
        for len in [0, 1, 2, 3, 20, 21, 64, 65, 66, 130] {
            for distinguishing_byte in 0..20 {
                // Both the first swap and subsequent runs must move the entire payload.
                let mut rows: Vec<_> = (0..len)
                    .map(|i| {
                        let mut signer = [0; 20];
                        signer[distinguishing_byte] = (i / 3) as u8;
                        Voter::<N> {
                            signer,
                            payload: [i as u8; N],
                        }
                    })
                    .collect();
                let expected: Vec<_> = rows.chunks(3).map(|c| c.last().unwrap().clone()).collect();
                compact(&mut rows);
                assert_eq!(rows, expected);
            }
        }
        let row = |k| Voter::<N> {
            signer: [k; 20],
            payload: [k; N],
        };
        let mut rows = vec![row(1), row(2), row(1)];
        compact(&mut rows);
        assert_eq!(rows, [row(1), row(2), row(1)]);
        let mut boundary: Vec<_> = (0..65).map(row).collect();
        compact(&mut boundary);
        assert_eq!(boundary.len(), 65);
        boundary[64].signer = [63; 20];
        compact(&mut boundary);
        assert_eq!(boundary.len(), 64);
        assert_eq!(boundary[63].payload, [64; N]);
    }

    #[test]
    fn qc_rows() {
        exercise::<76>(96);
    }

    #[test]
    fn tc_rows() {
        exercise::<84>(104);
    }
}
