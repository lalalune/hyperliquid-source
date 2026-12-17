// MIT. Only the allocation decision, with no I/O or allocation.
#[derive(Debug, PartialEq)]
pub enum Plan {
    Buffered,
    ZeroDivisor,
    Direct {
        start: u64,
        span: u64,
        allocation: u64,
    },
}

pub fn plan(direct: bool, alignment: impl FnOnce() -> u64, offset: u64, len: u64) -> Plan {
    if !direct {
        return Plan::Buffered;
    }
    let unit = alignment();
    if unit == 0 {
        return Plan::ZeroDivisor;
    }
    let round = |n: u64| {
        let biased = n.wrapping_add(unit - 1);
        biased - biased % unit
    };
    let start = offset & unit.wrapping_neg();
    let span = round(offset.wrapping_add(len)).wrapping_sub(start);
    Plan::Direct {
        start,
        span,
        allocation: round(span).wrapping_add(unit),
    }
}

#[test]
fn dispatch_and_rounding() {
    assert_eq!(
        plan(false, || panic!("alignment queried"), 1, 1),
        Plan::Buffered
    );
    assert_eq!(plan(true, || 0, 1, 1), Plan::ZeroDivisor);
    for (unit, offset, len, start, span, allocation) in [
        (4096, 4095, 2, 0, 8192, 12288),
        (4096, 4096, 0, 4096, 0, 4096),
        (512, 513, 511, 512, 512, 1024),
        (4096, u64::MAX, 1, u64::MAX - 4095, 4096, 8192),
        (6, 10, 1, 10, 2, 12),
    ] {
        assert_eq!(
            plan(true, || unit, offset, len),
            Plan::Direct {
                start,
                span,
                allocation
            }
        );
    }
}
