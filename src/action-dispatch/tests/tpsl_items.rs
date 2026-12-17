//! RE-010 #3924. The TP/SL item models of `reply.rs` against the #115 order
//! consumer `0x2c28f20`.
//!
//! `vectors.tsv` holds the item vectors that
//! `research/work-items/RE-010-node115-order-waiting-statuses/verify.py`
//! read from the consumer's output slot after interpreting its perp and spot
//! TP/SL arms. `parent` marks the parent item the run started with, `ok:N` an
//! item with word 0x1a2 and tag N, `err:X` an error item with word X, and `-`
//! no item. `rows` counts the group's rows (a final tag-2 row included),
//! `placements` holds one planned result per row and `placed` the number of
//! placements the target made; the models must consume exactly that many.
//! Rows with `rests` `-` in `normalTpsl` start at the arm entry.
use std::cell::Cell;

use action_dispatch::reply::{
    normal_tpsl_group, position_tpsl_group, OrderStatus, EMPTY_TPSL_GROUP,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-node115-order-waiting-statuses/vectors.tsv");

struct Row {
    grouping: &'static str,
    case: &'static str,
    rests: Option<u8>,
    rows: usize,
    placements: Vec<Result<(), u16>>,
    placed: usize,
    items: Vec<&'static str>,
}

/// Feeds every planned placement and counts the ones the model takes.
fn counted<T>(row: &Row, model: impl FnOnce(&mut dyn Iterator<Item = Result<(), u16>>) -> T) -> T {
    let taken = Cell::new(0);
    let mut feed = row
        .placements
        .iter()
        .copied()
        .inspect(|_| taken.set(taken.get() + 1));
    let out = model(&mut feed);
    assert_eq!(
        taken.get(),
        row.placed,
        "{} {}: placements consumed",
        row.grouping,
        row.case
    );
    out
}

fn list(field: &'static str) -> Vec<&'static str> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(',').collect()
    }
}

fn rows() -> Vec<Row> {
    VECTORS
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 9, "{line}");
            let placements = list(f[5])
                .into_iter()
                .map(|p| match p.strip_prefix("err:") {
                    Some(code) => Err(u16::from_str_radix(code, 16).unwrap()),
                    None => Ok(()),
                })
                .collect();
            Row {
                grouping: f[1],
                case: f[2],
                rests: f[3].parse().ok(),
                rows: f[4].parse().unwrap(),
                placements,
                placed: f[6].parse().unwrap(),
                items: list(f[7]),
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

/// Runs started after a placed parent: the parent item comes first.
fn normal(row: &Row, rule: fn(bool) -> bool) -> Vec<String> {
    let parent = OrderStatus::placed(777, None, None);
    let rests = rule(row.rests.unwrap() == 1);
    let items = counted(row, |feed| {
        normal_tpsl_group(Some(Ok((parent, rests))), feed)
    });
    assert_eq!(items[0], Ok(parent));
    std::iter::once("parent".to_string())
        .chain(items[1..].iter().map(text))
        .collect()
}

/// Runs from the arm entry: the first planned result is the parent's.
fn normal_from_entry(row: &Row) -> Vec<String> {
    let parent = OrderStatus::placed(777, None, None);
    counted(row, |feed| {
        let first = feed.next().map(|placed| placed.map(|()| (parent, false)));
        normal_tpsl_group(first, feed)
    })
    .iter()
    .map(text)
    .collect()
}

#[test]
fn tpsl_items_match_the_consumer() {
    let rows = rows();
    assert_eq!(rows.len(), 40);
    let mut checked = 0;
    for row in &rows {
        let got: Vec<String> = match (row.grouping, row.rests) {
            // Byte 2 is outside the placement domain; the target computes 3 ^ 2.
            ("normalTpsl", Some(2)) => {
                assert!(
                    row.items[1..].iter().all(|item| *item == "ok:1"),
                    "{}",
                    row.case
                );
                continue;
            }
            ("normalTpsl", Some(_)) => normal(row, |rests| rests),
            ("normalTpsl", None) => normal_from_entry(row),
            ("positionTpsl", None) => counted(row, |feed| position_tpsl_group(row.rows, feed))
                .iter()
                .map(text)
                .collect(),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, row.items, "{} {}", row.grouping, row.case);
        checked += 1;
    }
    assert_eq!(checked, 38);
    // A failed positionTpsl placement ends the group: later rows are not placed.
    let second = rows
        .iter()
        .filter(|row| row.case == "second order fails")
        .collect::<Vec<_>>();
    assert_eq!(second.len(), 2);
    for row in second {
        assert_eq!((row.placements.len(), row.placed), (3, 2));
        assert_eq!(row.items, ["err:77"]);
    }
    // A failed normalTpsl child keeps the rest rule for the later children.
    for row in rows
        .iter()
        .filter(|row| row.case == "first child fails, parent rests")
    {
        assert_eq!(row.items, ["parent", "err:77", "ok:2"]);
    }
    // A failed parent is the only item, and no child is placed.
    for row in rows
        .iter()
        .filter(|row| row.case == "parent fails, two children")
    {
        assert_eq!(
            (row.rows, row.placed, row.items.as_slice()),
            (3, 1, &["err:77"][..])
        );
    }
    // Without a parent row: word 0x6e. positionTpsl gives 0x6e only without any
    // row; a first row of tag 2 leaves it without an item.
    let empty = format!("err:{EMPTY_TPSL_GROUP:x}");
    for row in rows.iter().filter(|row| row.placements.is_empty()) {
        let want: &[&str] = match (row.grouping, row.rows) {
            ("positionTpsl", 1) => &[],
            _ => &[empty.as_str()],
        };
        assert_eq!(row.items, want, "{} {}", row.grouping, row.case);
    }
    assert_eq!(
        rows.iter().filter(|row| row.placements.is_empty()).count(),
        8
    );
    assert_eq!(OrderStatus::tpsl_child(true).tag(), 2);
    assert_eq!(OrderStatus::tpsl_child(false).tag(), 3);
}

#[test]
fn inverted_child_rule_and_continuing_groups_miss() {
    let rows = rows();
    // The opposite rest rule misses every normalTpsl row with a placed child.
    let normal_rows: Vec<&Row> = rows
        .iter()
        .filter(|row| row.grouping == "normalTpsl" && matches!(row.rests, Some(0 | 1)))
        .collect();
    assert_eq!(normal_rows.len(), 16);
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
    assert_eq!(failing, 4);
    // Placing the children after a failed parent keeps their items next to the error.
    for row in rows
        .iter()
        .filter(|row| row.case == "parent fails, two children")
    {
        assert_ne!(row.items, ["err:77", "ok:3", "ok:3"]);
    }
}
