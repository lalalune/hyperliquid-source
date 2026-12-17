use node115_order_group_admission::{
    prepared::{finish, Checks},
    PreparedRow, ProjectionError,
};

#[derive(Default)]
struct State {
    trace: String,
    fail: char,
}

impl Checks for State {
    fn shares(&mut self) -> Result<(), u16> {
        self.trace.push('s');
        if self.fail == 's' {
            Err(0x13e)
        } else {
            Ok(())
        }
    }
    fn owner_exists(&mut self) -> bool {
        self.trace.push('o');
        self.fail != 'o'
    }
    fn approval(&mut self, builder: &[u8; 20]) -> Option<u64> {
        assert_eq!(*builder, std::array::from_fn(|i| 56 + i as u8));
        self.trace.push('a');
        match self.fail {
            'a' => None,
            'l' => Some(99),
            _ => Some(100),
        }
    }
    fn collect_costs(&mut self, rows: &[PreparedRow]) -> Result<(), u16> {
        assert_eq!(rows, &[[0; 72]; 2]);
        self.trace.push('c');
        if self.fail == 'c' {
            Err(0x196)
        } else {
            Ok(())
        }
    }
    fn requirement(&mut self, bid: u32) -> Result<u64, u16> {
        assert!(matches!(bid, 1 | 100_000_000));
        self.trace.push('r');
        if self.fail == 'r' {
            Err(0x154)
        } else {
            Ok(1 << 63)
        }
    }
    fn balance(&mut self) -> u64 {
        self.trace.push('b');
        if self.fail == 'b' {
            i64::MAX as u64
        } else {
            1 << 63
        }
    }
}

fn input(mode: u32, bid: u32, fee: Option<u64>) -> [u8; 88] {
    let mut data = std::array::from_fn(|i| i as u8);
    data[24..32].copy_from_slice(&if fee.is_some() { 0u64 } else { 1 << 63 }.to_le_bytes());
    data[40..48].fill(0);
    data[48..56].copy_from_slice(&fee.unwrap_or(u64::MAX).to_le_bytes());
    data[80..84].copy_from_slice(&mode.to_le_bytes());
    data[84..].copy_from_slice(&bid.to_le_bytes());
    data
}

#[test]
fn preconditions_and_short_circuits() {
    for (mode, bid, count, fee, fail, expected, trace) in [
        (3, 100_000_001, 0, Some(101), '-', 0xb6, ""),
        (3, u32::MAX, 2, None, '-', 0xb6, ""),
        (3, 100_000_000, 0, Some(101), '-', 0x6e, ""),
        (3, 1, 2, Some(101), '-', 0x13a, ""),
        (1, u32::MAX, 2, Some(u64::MAX), '-', 0x13a, ""),
        (3, 1, 2, Some(100), 's', 0x13e, "s"),
        (3, 1, 2, Some(0), 'o', 0x139, "so"),
        (3, 1, 2, Some(100), 'a', 0x139, "soa"),
        (3, 1, 2, Some(100), 'l', 0x139, "soa"),
        (3, 1, 2, Some(100), 'c', 0x196, "soac"),
        (3, 1, 2, Some(100), 'r', 0x154, "soacr"),
        (3, 1, 2, None, 'b', 0xb8, "crb"),
        (3, 100_000_000, 2, Some(100), '-', 0x1a2, "soacrb"),
        (3, 0, 2, Some(0), '-', 0x1a2, "so"),
        (0, u32::MAX, 2, None, '-', 0x1a2, ""),
        (1, u32::MAX, 2, Some(0), '-', 0x72, "so"),
        (2, 1, 2, None, '-', 0x70, ""),
    ] {
        let mut state = State {
            fail,
            ..State::default()
        };
        let mut out = [0xab; 112];
        assert_eq!(
            finish(
                &input(mode, bid, fee),
                4,
                8,
                &[[0; 72]; 2][..count],
                &mut state,
                &mut out
            ),
            Ok(expected)
        );
        assert_eq!(state.trace, trace);
        assert_eq!(out[..2], expected.to_le_bytes());
    }
}

#[test]
fn rejected_premises_leave_result_untouched() {
    let mut out = [7; 112];
    let mut state = State::default();
    assert_eq!(
        finish(&input(4, 0, None), 1, 8, &[], &mut state, &mut out),
        Err(ProjectionError::UnsupportedMode)
    );
    assert_eq!(
        finish(&input(2, 0, None), 1, 8, &[[2; 72]], &mut state, &mut out),
        Err(ProjectionError::InvalidDirection)
    );
    assert_eq!(out, [7; 112]);
}
