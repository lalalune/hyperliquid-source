//! Tagged trailingStop JSON at #115 0x36aef70 -> 0x46d4190.
use action_wire::user::{
    orders::{OrderAction, Retracement},
    ContainerMode,
};
use l1_shared::agent_wire::{AgentWireError, PrettyJsonState};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-005-i3912-pair23-A-trailing-stop/vectors.tsv");

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
        .collect()
}

fn text(hex: &str) -> String {
    String::from_utf8(bytes(hex)).unwrap()
}

#[test]
fn replay_dispatch_on_both_messagepack_forms() {
    assert_eq!(VECTORS.lines().count(), 16);
    for (n, row) in VECTORS.lines().enumerate() {
        let f: [&str; 11] = row.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let size = text(f[2]);
        let value = text(f[5]);
        let price = (f[6] != "-").then(|| text(f[6]));
        let action = OrderAction::TrailingStop {
            asset: f[0].parse().unwrap(),
            is_buy: f[1] == "1",
            size: &size,
            reduce_only: f[3] == "1",
            retracement: match f[4] {
                "0" => Retracement::Pct(&value),
                "1" => Retracement::Px(&value),
                _ => panic!("unexpected retracement"),
            },
            activation_px: price.as_deref(),
        };
        let indent = bytes(f[7]);
        let depth = f[8].parse().unwrap();
        let prefix = bytes(f[9]);
        let expected = bytes(f[10]);
        for mode in [ContainerMode::Map, ContainerMode::Array] {
            let wire = action.encode(mode).unwrap();
            let decoded = OrderAction::decode(&wire).unwrap();
            assert_eq!(decoded, action);
            assert_eq!(decoded.variant().canonical_tag, 0xdf);
            for capacity in prefix.len()..=expected.len() + 1 {
                let mut out = Vec::with_capacity(capacity);
                out.extend_from_slice(&prefix);
                let mut state = PrettyJsonState::with_indent(&indent, depth);
                assert_eq!(
                    decoded.write_trailing_stop_pretty_json(&mut state, &mut out),
                    Ok(true)
                );
                assert_eq!(out, expected, "case {n} capacity {capacity}");
                assert_eq!(state.current_indent, depth);
                assert!(state.has_value);
            }
        }
    }
}

#[test]
fn depth_failure_preserves_the_observed_prefix() {
    for retracement in [Retracement::Pct("0"), Retracement::Px("0")] {
        let action = OrderAction::TrailingStop {
            asset: 0,
            is_buy: false,
            size: "",
            reduce_only: false,
            retracement,
            activation_px: None,
        };
        for depth in [usize::MAX, usize::MAX - 1] {
            let mut state = PrettyJsonState::with_indent(b"", depth);
            let mut out = Vec::new();
            assert_eq!(
                action.write_trailing_stop_pretty_json(&mut state, &mut out),
                Err(AgentWireError::IndentOverflow)
            );
            assert_eq!(state.current_indent, usize::MAX);
            assert_eq!(state.has_value, depth != usize::MAX);
            if depth == usize::MAX {
                assert!(out.is_empty());
            } else {
                assert_eq!(
                    out,
                    br#"{
"type": "trailingStop",
"asset": 0,
"isBuy": false,
"sz": "",
"reduceOnly": false,
"retracement": "#
                );
            }
        }
    }
}

#[test]
fn unrelated_order_does_not_start_a_record() {
    let other = OrderAction::Cancel {
        cancels: vec![],
        f: false,
    };
    let mut state = PrettyJsonState::new();
    let mut out = b"prefix".to_vec();
    assert_eq!(
        other.write_trailing_stop_pretty_json(&mut state, &mut out),
        Ok(false)
    );
    assert_eq!(out, b"prefix");
    assert_eq!(state, PrettyJsonState::new());
}
