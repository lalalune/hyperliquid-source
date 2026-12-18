//! RE-009 #3923. The Order branch measured by the ABCI observer.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Order {
    rows: Vec<Row>,
    builder: Option<Builder>,
    group: Group,
}
#[repr(C)]
struct Builder {
    shares: Vec<Share>,
    fee: u64,
    address: [u8; 20],
}
#[repr(C)]
struct Share {
    share: u64,
    address: [u8; 20],
}
#[allow(dead_code)]
struct Row([u64; 7]);
#[derive(Clone, Copy)]
pub enum Group {
    None,
    Normal,
    Position,
    P(u32),
}
// Only the size, success niche, two errors and out-of-line drop matter here.
#[repr(u16, align(16))]
pub enum Status {
    Wide(Vec<u8>, [u64; 10]),
    Many(Vec<Status>),
    Shared(std::sync::Arc<dyn std::any::Any + Send + Sync>),
    Priority = 182,
    TooMany = 317,
    End = 417,
}
type Output = Result<Option<Vec<u8>>, Status>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn encode(row: &Row, out: &mut Vec<u8>);
}
#[inline(never)]
fn row_bytes(row: &Row) -> Vec<u8> {
    let mut out = Vec::new();
    encode(row, &mut out);
    out
}
#[inline(never)]
pub fn message(o: &Order) -> Output {
    let g = o.group;
    let mut v = vec![1u8];
    let code = number(g, o)?;
    v.extend(code.to_be_bytes());
    if let Some(b) = &o.builder {
        v.push(if b.shares.is_empty() { 2 } else { 3 });
        v.extend(b.address);
        v.extend(b.fee.to_be_bytes());
        if !b.shares.is_empty() {
            let count = u8::try_from(b.shares.len()).map_err(|_| Status::TooMany)?;
            v.push(count);
            for s in &b.shares {
                v.extend(s.address);
                v.extend(s.share.to_be_bytes());
            }
        }
    } else {
        v.push(0)
    }
    v.extend(o.rows.iter().flat_map(row_bytes));
    Ok(Some(v))
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(message as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Status> as *const ());
}

#[inline(always)]
fn number(g: Group, o: &Order) -> Result<u32, Status> {
    let valid = match g {
        Group::P(n) => n <= 100_000_000,
        _ => true,
    };
    if !valid {
        return Err(Status::Priority);
    }
    let code = match o.group {
        Group::None => 0,
        Group::Normal => 1,
        Group::Position => 2,
        Group::P(n) => n.checked_add(3).ok_or(Status::Priority)?,
    };
    Ok(code)
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Order, builder) == 24);
    assert!(offset_of!(Order, group) == 80);
    assert!(offset_of!(Builder, address) == 32);
    assert!(size_of::<Share>() == 32);
    assert!(size_of::<Row>() == 56);
    assert!(size_of::<Output>() == 112);
};

// Synthetic framing tests only. A marker reveals traversal order without
// assuming a format for the downstream row encoder.
#[cfg(test)]
fn encode(row: &Row, out: &mut Vec<u8>) {
    out.push(row.0[0] as u8);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn order(group: Group) -> Order {
        Order {
            rows: vec![],
            builder: None,
            group,
        }
    }
    fn body(o: &Order) -> Vec<u8> {
        message(o).ok().flatten().unwrap()
    }
    #[test]
    fn grouping() {
        for (g, code) in [
            (Group::None, 0u32),
            (Group::Normal, 1),
            (Group::Position, 2),
            (Group::P(0), 3),
            (Group::P(100_000_000), 100_000_003),
        ] {
            let bytes = body(&order(g));
            assert_eq!(bytes.len(), 6);
            assert_eq!(bytes[0], 1);
            assert_eq!(&bytes[1..5], &code.to_be_bytes());
            assert_eq!(bytes[5], 0);
        }
        for p in [100_000_001, u32::MAX - 3, u32::MAX] {
            assert!(matches!(
                message(&order(Group::P(p))),
                Err(Status::Priority)
            ));
        }
    }
    #[test]
    fn builder_and_rows() {
        for n in [0, 1, 255, 256] {
            let mut o = order(Group::Position);
            o.builder = Some(Builder {
                fee: 0x1020304050607080,
                address: [0xcc; 20],
                shares: (0..n)
                    .map(|i| Share {
                        address: [i as u8; 20],
                        share: i + 1,
                    })
                    .collect(),
            });
            o.rows = vec![Row([0x90; 7]), Row([0x40; 7])];
            if n == 256 {
                assert!(matches!(message(&o), Err(Status::TooMany)));
                o.group = Group::P(100_000_001);
                assert!(matches!(message(&o), Err(Status::Priority)));
                continue;
            }
            let mut v = vec![1, 0, 0, 0, 2, if n == 0 { 2 } else { 3 }];
            v.extend([0xcc; 20]);
            v.extend([16, 32, 48, 64, 80, 96, 112, 128]);
            if n > 0 {
                v.push(n as u8);
                for i in 0..n {
                    v.extend([i as u8; 20]);
                    v.extend([0, 0, 0, 0, 0, 0, 0, (i + 1) as u8]);
                }
            }
            v.extend([0x90, 0x40]);
            assert_eq!(body(&o), v);
        }
    }
}
