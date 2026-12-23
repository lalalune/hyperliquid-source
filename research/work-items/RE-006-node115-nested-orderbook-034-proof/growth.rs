//! Packet-only projection. Addresses are opaque integers, never dereferenced.
use node115_insert_return::{HeadSlot, InsertError, InsertPlan, SlabHeader, plan_insert};

const WIDTH: u64 = 0x110;
const LIMIT: u64 = (1 << 63) - 8;

#[derive(Debug, PartialEq)]
enum Stop {
    Child(InsertError),
    Size,
    Null(u64),
}

// Caller supplies a valid slab and an allocation outcome for a full append.
// Return the completed child plan, active buffer and destination address.
fn bind(
    header: SlabHeader,
    slot: HeadSlot,
    buffer: u64,
    allocate: impl FnOnce(Option<u64>, u64) -> u64,
) -> Result<(InsertPlan, u64, u64), Stop> {
    let mut plan = plan_insert(header, slot).map_err(Stop::Child)?;
    let base = if plan.grew_collection {
        let count = header.capacity.wrapping_mul(2).max(4);
        let bytes = count
            .checked_mul(WIDTH)
            .filter(|&n| n <= LIMIT)
            .ok_or(Stop::Size)?;
        let ptr = allocate((header.capacity != 0).then_some(buffer), bytes);
        if ptr == 0 {
            return Err(Stop::Null(bytes));
        }
        plan.next.capacity = count;
        ptr
    } else {
        buffer
    };
    let dest = base.wrapping_add(plan.returned_index.wrapping_mul(WIDTH));
    Ok((plan, base, dest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeadSlot::*;

    fn full(n: u64) -> SlabHeader {
        SlabHeader {
            capacity: n,
            length: n,
            counter: n,
            head: n,
        }
    }

    #[test]
    fn allocation_and_relocation() {
        for (n, count, bytes) in [
            (0, 4, 1088),
            (1, 4, 1088),
            (2, 4, 1088),
            (3, 6, 1632),
            (8, 16, 4352),
        ] {
            let (p, base, dest) = bind(full(n), Occupied, 0x1000, |old, size| {
                assert_eq!(old, if n == 0 { None } else { Some(0x1000) });
                assert_eq!(size, bytes);
                0x8000
            })
            .unwrap();
            assert_eq!(
                (p.returned_index, base, dest),
                (n, 0x8000, 0x8000 + n * 272)
            );
            assert_eq!(
                p.next,
                SlabHeader {
                    capacity: count,
                    ..full(n + 1)
                }
            );
            // A second append must use the newly published spare capacity.
            let (q, _, addr) = bind(p.next, Occupied, base, |_, _| unreachable!()).unwrap();
            assert_eq!(addr, dest + 272);
            assert!(!q.grew_collection);
        }
    }

    #[test]
    fn reuse_even_at_capacity() {
        let h = SlabHeader {
            head: 1,
            counter: 2,
            ..full(3)
        };
        let (p, _, dest) = bind(h, Vacant { next_head: 3 }, 0x1000, |_, _| unreachable!()).unwrap();
        assert_eq!((p.next, dest), (full(3), 0x1110));
        assert!(matches!(
            bind(h, Occupied, 0, |_, _| unreachable!()),
            Err(Stop::Child(_))
        ));
    }

    #[test]
    fn layout_and_null_exits() {
        let last = LIMIT / 544;
        assert_eq!(
            bind(full(last), Occupied, 8, |_, _| 0),
            Err(Stop::Null(last * 544))
        );
        for n in [last + 1, LIMIT / 272] {
            assert_eq!(
                bind(full(n), Occupied, 8, |_, _| unreachable!()),
                Err(Stop::Size)
            );
        }
        assert_eq!(bind(full(0), Occupied, 8, |_, _| 0), Err(Stop::Null(1088)));
    }
}
