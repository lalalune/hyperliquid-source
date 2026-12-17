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
    fn failure_payload(&self) -> Option<&[u8; 110]> {
        Some(&[0x53; 110])
    }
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

use node115_order_group_admission::conversion::{prepare, Batch, Conversion, Image, InputRow};

fn image(seed: u8, status: u16) -> Image {
    let mut bytes = std::array::from_fn(|i| seed.wrapping_add(i as u8));
    bytes[..2].copy_from_slice(&status.to_le_bytes());
    bytes[56] = 1;
    bytes
}

impl Conversion for State {
    fn precheck(&mut self, rows: &[InputRow], parameter: u32) -> Image {
        self.trace.push_str(&format!("{}@{parameter}", rows.len()));
        image(91, if self.fail == 'p' { 0x55 } else { 0x1a2 })
    }
    fn convert(&mut self, row: &InputRow, identity: &[u8; 20]) -> Image {
        assert_eq!(identity, &[9; 20]);
        self.trace.push(row[55] as char);
        image(
            row[0],
            if self.fail == row[55] as char {
                0x196
            } else {
                0x1a2
            },
        )
    }
}

#[test]
fn terminator_truncates_conversion_after_full_precheck() {
    let mut state = State::default();
    let mut out = [0xaa; 112];
    let mut rows: [InputRow; 4] = std::array::from_fn(|i| [b'A' + i as u8; 56]);
    for row in &mut rows {
        row[54] = 1;
    }
    rows[2][54] = 2;
    let batch = prepare(
        &input(0, u32::MAX, None),
        &rows,
        &[9; 20],
        [4, 8],
        &mut state,
        &mut out,
    )
    .unwrap();
    let expected: Vec<PreparedRow> = [b'A', b'B']
        .map(|seed| image(seed, 0x1a2)[8..80].try_into().unwrap())
        .to_vec();
    assert_eq!(batch, Batch::Prepared(expected));
    assert_eq!(state.trace, "4@0AB");
    assert_eq!(out[24..32], 2u64.to_le_bytes());
    assert_eq!(out[2..8], [0xaa; 6]);
    for slice in [&rows[2..], &rows[..0]] {
        state.trace.clear();
        let result = prepare(
            &input(3, 1, None),
            slice,
            &[9; 20],
            [0, 8],
            &mut state,
            &mut out,
        )
        .unwrap();
        assert!(matches!(result, Batch::Rejected(_)));
        assert_eq!(out[..2], 0x6eu16.to_le_bytes());
        assert_eq!(state.trace, format!("{}@1", slice.len()));
    }
}

#[test]
fn failure_before_bid_cap_discards_converted_prefix() {
    for (fail, trace, error) in [
        ('p', "3@100000001", image(91, 0x55)),
        ('B', "3@100000001AB", image(b'B', 0x196)),
    ] {
        let mut state = State {
            fail,
            ..State::default()
        };
        let mut out = [0; 112];
        let rows = [b'A', b'B', b'C'].map(|key| [key; 56]);
        let batch = prepare(
            &input(3, 100_000_001, None),
            &rows,
            &[9; 20],
            [4, 8],
            &mut state,
            &mut out,
        )
        .unwrap();
        assert_eq!(batch, Batch::Rejected([error]));
        assert_eq!(out, error);
        assert_eq!(state.trace, trace);
    }
}

#[test]
fn helper_payload_is_forwarded_only_on_helper_failure() {
    for (fail, status) in [
        ('s', 0x13eu16),
        ('c', 0x196),
        ('r', 0x154),
        ('o', 0x139),
        ('b', 0xb8),
    ] {
        let mut state = State {
            fail,
            ..State::default()
        };
        let mut out = [0xaa; 112];
        let result = finish(
            &input(3, 1, Some(100)),
            4,
            8,
            &[[0; 72]; 2],
            &mut state,
            &mut out,
        );
        assert_eq!(result, Ok(status));
        assert_eq!(out[..2], status.to_le_bytes());
        assert_eq!(
            out[2..],
            if matches!(fail, 'o' | 'b') {
                [0xaa; 110]
            } else {
                [0x53; 110]
            }
        );
    }
}

#[test]
fn conversion_success_feeds_group_checks() {
    use node115_order_group_admission::{admit, conversion::Converted};
    let fields = Converted {
        asset: 12345,
        price: 100,
        lots: 0,
        size_step: 100,
        trigger_price: 90,
    };
    let mut row = [0; 56];
    row[9] = 2;
    row[54] = 1;
    row[1..9].fill(0xeb);
    row[37..53].fill(0x64);
    let project =
        |r: &InputRow| -> PreparedRow { fields.success(r, [0xa5; 112])[8..80].try_into().unwrap() };
    let limit = project(&row);
    assert_eq!(&limit[17..25], &[0xeb; 8]);
    assert_eq!(&limit[51..67], &[0x64; 16]);
    assert_eq!(&limit[26..32], &[0xa5; 6]);
    assert_eq!(&limit[67..], &[0xa5; 5]);
    row[9] = 1;
    row[8] = 0;
    assert_eq!(admit(1, &[limit, project(&row)]), Ok(0x6f));
    row[53] = 1;
    let trigger = project(&row);
    assert_eq!(&trigger[16..24], &90u64.to_le_bytes());
    assert_eq!(admit(1, &[limit, trigger]), Ok(0x1a2));
    row[54] = 0;
    assert_eq!(admit(1, &[limit, project(&row)]), Ok(0x70));
}

#[test]
fn scale_precedence_and_success_image() {
    use node115_order_group_admission::conversion::{Converted, ScaleError};
    let mut row = [0; 56];
    row[24] = 1;
    assert_eq!(
        Converted::scale(&row, 4, 7),
        Err(ScaleError::InvalidDecimals)
    );
    assert_eq!(Converted::scale(&row, 4, 6), Err(ScaleError::Status(0x69)));
    row[16..24].copy_from_slice(&500_000_000u64.to_le_bytes());
    assert_eq!(Converted::scale(&row, 4, 6), Err(ScaleError::Status(0x6a)));
    row[24] = 0;
    assert_eq!(Converted::scale(&row, 4, 6), Err(ScaleError::Status(0x69)));
    row[9] = 2;
    row[54] = 1;
    let limit = Converted::scale(&row, 4, 6).unwrap();
    assert_eq!(limit.lots, 0);
    row[9] = 1;
    row[..8].copy_from_slice(&700_000_000u64.to_le_bytes());
    row[24] = 200;
    let image = Converted::scale(&row, 4, 6)
        .unwrap()
        .success(&row, [0; 112]);
    for (offset, value) in [(8, 1u64), (16, 2), (24, 7), (40, 5), (48, 4)] {
        assert_eq!(&image[offset..offset + 8], &value.to_le_bytes());
    }
}

#[test]
fn client_id_follows_lookup_and_reuses_only_the_helper_slot() {
    use node115_order_group_admission::conversion::after_lookup;
    let mut row = [0; 56];
    row[36] = 1;
    let dest = [0x57; 112];
    let mut slot = [0xac; 112];
    slot[..2].copy_from_slice(&0x2a2u16.to_le_bytes());
    assert_eq!(after_lookup(&row, slot, dest), Err(slot));
    slot[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    let mut local = dest;
    local[..2].copy_from_slice(&0x84u16.to_le_bytes());
    assert_eq!(after_lookup(&row, slot, dest), Err(local));
    row[52] = 1;
    let mut reused = slot;
    reused[..16].copy_from_slice(&row[37..53]);
    assert_eq!(after_lookup(&row, slot, dest), Ok(reused));
    row[36] = 0;
    assert_eq!(after_lookup(&row, slot, dest), Ok(slot));
}

#[test]
fn market_lookup_before_client_id_preserves_inner_error() {
    use node115_order_group_admission::conversion::{after_lookup, Converted, Market};
    use std::collections::BTreeSet;
    let mut row = [0; 56];
    row[9] = 2;
    row[16] = 100;
    row[36] = 1;
    let user = [7; 20];
    let market = Market {
        users: &BTreeSet::new(),
        halted: &BTreeSet::new(),
        limit: 0,
        mode: 0,
        account_word: 0,
        default_enabled: 0,
    };
    let scaled = Converted::scale(&row, 10000, 0).unwrap();
    let blocked = scaled.lookup(
        &row,
        &user,
        &market,
        |_, _| unreachable!(),
        &[1; 24],
        [2; 112],
    );
    assert_eq!(&blocked[..2], &[0x62, 0]);
    row[54] = 1;
    let scaled = Converted::scale(&row, 10000, 0).unwrap();
    let result = scaled.lookup(&row, &user, &market, |_, _| None, &[1; 24], [2; 112]);
    let failure = after_lookup(&row, result, [3; 112]).unwrap_err();
    assert_eq!(&failure[..4], &[0xc8, 0, 2, 2]);
    assert_eq!(&failure[4..8], &110000u32.to_le_bytes());
    assert_eq!(&failure[8..16], &0x8000000000000016u64.to_le_bytes());
    assert_eq!(&failure[16..40], &[1; 24]);
    assert_eq!(&failure[40..], &[2; 72]);
    for (asset, external) in [(99_899_999, 99_999_999u32), (99_900_000, u32::MAX)] {
        let scaled = Converted::scale(&row, asset, 0).unwrap();
        let slot = scaled.lookup(&row, &user, &market, |_, _| None, &[1; 24], [2; 112]);
        assert_eq!(&slot[4..8], &external.to_le_bytes());
    }
}
