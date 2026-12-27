// MIT. A local projection at 0x3bfb25d. Units are raw unsigned quantities.
#[derive(Debug, PartialEq)]
pub enum Exit {
    Continue,
    TotalFailure,
}

pub fn debit(pair: &mut [u64; 2], share: u64, report: &mut dyn FnMut([u64; 2])) -> Exit {
    let Some(total) = pair[0].checked_sub(share) else {
        return Exit::TotalFailure;
    };
    pair[0] = total;
    pair[1] = pair[1].checked_sub(share).unwrap_or_else(|| {
        report(*pair);
        0
    });
    Exit::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_partition() {
        const EDGE: [u64; 7] = [0, 1, 2, i64::MAX as u64, 1 << 63, u64::MAX - 1, u64::MAX];
        let mut paths = [0; 3];
        let mut old_differences = 0;
        for total in EDGE {
            for hold in EDGE {
                for share in EDGE {
                    let mut pair = [total, hold];
                    let mut observed = None;
                    let exit = debit(&mut pair, share, &mut |before| observed = Some(before));
                    // SUB sets CF on unsigned borrow. JB takes CF, JAE takes !CF.
                    let (path, expected) = if total < share {
                        (0, (Exit::TotalFailure, [total, hold], None))
                    } else if hold < share {
                        (
                            1,
                            (
                                Exit::Continue,
                                [total - share, 0],
                                Some([total - share, hold]),
                            ),
                        )
                    } else {
                        (2, (Exit::Continue, [total - share, hold - share], None))
                    };
                    assert_eq!((exit, pair, observed), expected);
                    paths[path] += 1;
                    // Projection of the prior two -= statements with checks disabled.
                    let old = [total.wrapping_sub(share), hold.wrapping_sub(share)];
                    old_differences += usize::from(old != pair);
                }
            }
        }
        println!("total failure, hold report, ordinary = {paths:?}");
        println!("prior wrapping pair differences = {old_differences}/343");
        assert_eq!(paths, [147, 56, 140]);
        assert_eq!(old_differences, 203);
    }
}
