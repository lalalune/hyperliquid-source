//! RE-010 #3924. `normal_tpsl_items` and `position_tpsl_items` against the
//! #115 order consumer `0x2c28f20`.
//!
//! `vectors.tsv` holds the item vectors that
//! `research/work-items/RE-010-node115-order-waiting-statuses/verify.py`
//! read from the consumer's output slot after interpreting its perp and spot
//! TP/SL arms. `parent` marks the parent item the run started with, `ok:N` an
//! item with word 0x1a2 and tag N, and `err:X` an error item with word X.
use action_dispatch::reply::{normal_tpsl_items, position_tpsl_items, OrderStatus};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-order-waiting-statuses/vectors.tsv"
);

struct Row {
    grouping: &'static str,
    case: &'static str,
    rests: Option<u8>,
    placements: Vec<Result<(), u16>>,
    items: Vec<&'static str>,
}

fn rows() -> Vec<Row> {
    VECTORS
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 8, "{line}");
            let placed: usize = f[5].parse().unwrap();
            let placements = f[4]
                .split(',')
                .take(placed)
                .map(|p| match p.strip_prefix("err:") {
                    Some(code) => Err(u16::from_str_radix(code, 16).unwrap()),
                    None => Ok(()),
                })
                .collect();
            Row {
                grouping: f[1],
                case: f[2],
                rests: f[3].parse().ok(),
                placements,
                items: f[6].split(',').collect(),
            }
        })
        .collect()
}

fn text(item: &Result<OrderStatus, u16>) -> String {
    match item {
        Ok(status) => format!("ok:{}", status.tag()),
        Err(code) => format!("err:{code:x}"),
    }
}

fn normal(row: &Row, rule: fn(bool) -> bool) -> Vec<String> {
    let parent = OrderStatus::placed(777, None, None);
    let rests = rule(row.rests.unwrap() == 1);
    let items = normal_tpsl_items(parent, rests, row.placements.clone());
    assert_eq!(items[0], Ok(parent));
    std::iter::once("parent".to_string())
        .chain(items[1..].iter().map(text))
        .collect()
}

#[test]
fn tpsl_items_match_the_consumer() {
    let rows = rows();
    assert_eq!(rows.len(), 26);
    let mut checked = 0;
    for row in &rows {
        let got: Vec<String> = match (row.grouping, row.rests) {
            // Byte 2 is outside the placement domain; the target computes 3 ^ 2.
            ("normalTpsl", Some(2)) => {
                assert!(row.items[1..].iter().all(|item| *item == "ok:1"), "{}", row.case);
                continue;
            }
            ("normalTpsl", _) => normal(row, |rests| rests),
            ("positionTpsl", None) => position_tpsl_items(row.placements.clone())
                .iter()
                .map(text)
                .collect(),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, row.items, "{} {}", row.grouping, row.case);
        checked += 1;
    }
    assert_eq!(checked, 24);
    assert_eq!(OrderStatus::tpsl_child(true).tag(), 2);
    assert_eq!(OrderStatus::tpsl_child(false).tag(), 3);
}

#[test]
fn inverted_child_rule_and_continuing_groups_miss() {
    let rows = rows();
    // The opposite rest rule misses every normalTpsl row with a placed child.
    let normal_rows: Vec<&Row> = rows
        .iter()
        .filter(|row| row.grouping == "normalTpsl" && row.rests != Some(2))
        .collect();
    assert_eq!(normal_rows.len(), 14);
    assert!(normal_rows
        .iter()
        .all(|row| normal(row, |rests| !rests) != row.items));
    // Keeping the placed orders next to the error misses the failing groups.
    let mut failing = 0;
    for row in rows.iter().filter(|row| row.grouping == "positionTpsl") {
        let kept: Vec<String> = row
            .placements
            .iter()
            .map(|placed| match placed {
                Ok(()) => "ok:3".to_string(),
                Err(code) => format!("err:{code:x}"),
            })
            .collect();
        if row.placements.iter().any(|placed| placed.is_err()) && row.placements.len() > 1 {
            assert_ne!(kept, row.items, "{}", row.case);
            failing += 1;
        }
    }
    assert_eq!(failing, 2);
}
