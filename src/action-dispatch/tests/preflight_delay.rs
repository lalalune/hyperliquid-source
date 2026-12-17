use action_dispatch::{
    callers::{Preflight, WrappedAction},
    selection::{ActionView, DispatchError},
};

fn input(action: ActionView<'_>) -> Preflight<'_> {
    Preflight {
        request: WrappedAction {
            user: [1; 20],
            action,
            flag: 0,
            words: [0; 2],
            context: None,
        },
        effective: [2; 20],
        settings: [0; 64],
    }
}

fn decode(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn detached_native_records() {
    let mut cases = 0;
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-router-callers/preflight-delay/inputs.txt"
    )
    .lines()
    {
        let c: Vec<_> = line.split_whitespace().collect();
        let leaf = decode(c[2]);
        let rows = decode(c[4]).repeat(c[3].parse().unwrap());
        let mut inner = ActionView::inline(&leaf);
        inner.rows = &rows;
        let mut bytes = [0; 40];
        bytes[0] = 0xba;
        let wrap = |action| ActionView {
            inner: Some(action),
            ..ActionView::inline(&bytes)
        };
        let first = wrap(&inner);
        let second = wrap(&first);
        let mut pre = input([inner, first, second][c[0].parse::<usize>().unwrap()]);
        pre.settings[..56].copy_from_slice(&decode(c[1]));
        let value = pre.delay().unwrap();
        assert_eq!(
            value.map_or_else(|e| e as u16, |_| 418),
            c[5].parse::<u16>().unwrap(),
            "{line}"
        );
        let seconds = match value {
            Ok(v) => {
                let bits = u64::from_str_radix(c[6], 16).unwrap();
                assert_eq!(v.to_bits(), bits, "{line}");
                f64::from_bits(bits)
            }
            Err(_) => 0.4,
        };
        assert_eq!(pre.scaled_delay(1.125), Ok(seconds * 1.125));
        cases += 1;
    }
    assert_eq!(cases, 331);
}

#[test]
fn invalid_views_do_not_use_the_native_fallback() {
    let mut bytes = [0; 96];
    bytes[0] = 0x94;
    bytes[24] = 1;
    assert_eq!(
        input(ActionView::inline(&bytes)).scaled_delay(1.),
        Err(DispatchError::InvalidRows)
    );
    bytes[0] = 0xba;
    assert_eq!(
        input(ActionView::inline(&bytes)).delay(),
        Err(DispatchError::MissingInner)
    );
    bytes[0] = 0x92;
    assert_eq!(
        input(ActionView::inline(&bytes[..88])).delay(),
        Err(DispatchError::Truncated)
    );
    bytes[0] = 0x88;
    bytes[24..32].copy_from_slice(&10001u64.to_le_bytes());
    let mut pre = input(ActionView::inline(&bytes[..32]));
    pre.settings[40..48].copy_from_slice(&2f64.to_le_bytes());
    pre.settings[56] = 1;
    assert_eq!(pre.scaled_delay(2.), Ok(0.8));
}
