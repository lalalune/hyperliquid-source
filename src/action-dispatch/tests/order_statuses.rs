//! Order statuses from the #115 status writers, RE-010 #3924.
//!
//! `vectors.tsv` holds the output of the four writers `0x2d3abc0`, `0x2d3aeb0`,
//! `0x5a22c10` and `0x5a22910` and of the item converter `0x420ca80`, both
//! interpreted from the ELF by
//! `research/work-items/RE-010-node115-order-status-writers/verify.py`.
//! Each successful row is rebuilt here from the placement fields a handler
//! result carries (order ID, optional client order ID and, for tag 0, the
//! two quantities) and must give the emulated item and reply bytes.
use action_dispatch::{
    reply::{
        quantity_text, response_json, static_error_reply, OrderStatus, OrderStatusReply,
        SuccessReply,
    },
    selection::HandlerResult,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-node115-order-status-writers/vectors.tsv");

struct Row {
    writer: String,
    case: String,
    oid: u64,
    tag: u8,
    cloid: Option<[u8; 16]>,
    words: [u64; 3],
    reply: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn word(text: &str) -> u64 {
    u64::from_le_bytes(hex(text).try_into().unwrap())
}

fn rows() -> Vec<Row> {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next().unwrap().split('\t').collect::<Vec<_>>()[..8],
        ["writer", "kind", "case", "oid", "cloid", "fills", "result", "tag"]
    );
    lines
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 16, "{line}");
            (f[6] == "ok").then(|| Row {
                writer: f[0].to_owned(),
                case: f[2].to_owned(),
                oid: f[3].parse().unwrap(),
                tag: f[7].parse().unwrap(),
                cloid: (f[8] == "1").then(|| hex(f[9]).try_into().unwrap()),
                words: [word(f[11]), word(f[12]), word(f[13])],
                reply: hex(f[14]),
            })
        })
        .collect()
}

/// The handler-side input: what a placement reports for one order.
fn placed(row: &Row) -> OrderStatus {
    let fill = (row.tag == 0).then(|| (f64::from_bits(row.words[0]), f64::from_bits(row.words[1])));
    OrderStatus::placed(row.oid, row.cloid, fill)
}

/// The fields of a 0x30-byte reply slot that `0x420ca80` defines.
fn reply_matches(reply: &OrderStatusReply, bytes: &[u8]) -> bool {
    let at = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let cloid = |id: &Option<[u8; 16]>| {
        bytes[1] == u8::from(id.is_some()) && id.is_none_or(|id| bytes[2..0x12] == id)
    };
    bytes[0] == reply.tag()
        && match reply {
            OrderStatusReply::Filled {
                total_size,
                average_price,
                order_id,
                client_order_id,
            } => {
                cloid(client_order_id)
                    && at(0x18) == total_size.to_bits()
                    && at(0x20) == average_price.to_bits()
                    && at(0x28) == *order_id
            }
            OrderStatusReply::Resting {
                order_id,
                client_order_id,
            } => cloid(client_order_id) && at(0x18) == *order_id,
            _ => false,
        }
}

fn cloid_text(id: &Option<[u8; 16]>) -> String {
    id.map(|id| {
        let digits: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(",\"cloid\":\"0x{digits}\"")
    })
    .unwrap_or_default()
}

#[test]
fn every_writer_row_rebuilds_from_its_placement() {
    let rows = rows();
    assert_eq!(rows.len(), 60);
    assert_eq!(rows.iter().filter(|row| row.tag == 0).count(), 38);
    assert_eq!(rows.iter().filter(|row| row.tag == 1).count(), 22);
    for row in &rows {
        let status = placed(row);
        assert_eq!(status.tag(), row.tag, "{} {}", row.writer, row.case);
        // The writer output: filled oid at +0x28, resting oid at +0x18.
        let oid = if row.tag == 0 {
            row.words[2]
        } else {
            row.words[0]
        };
        assert_eq!(oid, row.oid, "{} {}", row.writer, row.case);
        let reply = OrderStatusReply::from(status);
        assert!(
            reply_matches(&reply, &row.reply),
            "{} {}",
            row.writer,
            row.case
        );
    }
}

#[test]
fn handler_results_give_the_target_json() {
    let rows = rows();
    for (writer, count) in [
        ("0x2d3abc0", 20),
        ("0x2d3aeb0", 10),
        ("0x5a22c10", 20),
        ("0x5a22910", 10),
    ] {
        let batch: Vec<&Row> = rows.iter().filter(|row| row.writer == writer).collect();
        assert_eq!(batch.len(), count, "{writer}");
        let mut items: Vec<Result<OrderStatus, u16>> =
            batch.iter().map(|row| Ok(placed(row))).collect();
        items.push(Err(0x6e));
        let result = HandlerResult::<()>::Orders(items);
        let reply = SuccessReply::from_result(&result, 0).unwrap();
        let SuccessReply::Order(replies) = &reply else {
            panic!("not an order reply");
        };
        for (row, item) in batch.iter().zip(replies) {
            assert!(reply_matches(item, &row.reply), "{writer} {}", row.case);
        }
        // The JSON form, built here from the emulated reply fields alone.
        let mut expected: Vec<String> = batch
            .iter()
            .map(|row| {
                let size = f64::from_bits(row.words[0]);
                let price = f64::from_bits(row.words[1]);
                if row.tag == 0 {
                    format!(
                        "{{\"filled\":{{\"totalSz\":\"{}\",\"avgPx\":\"{}\",\"oid\":{}{}}}}}",
                        quantity_text(size),
                        quantity_text(price),
                        row.oid,
                        cloid_text(&row.cloid)
                    )
                } else {
                    format!(
                        "{{\"resting\":{{\"oid\":{}{}}}}}",
                        row.oid,
                        cloid_text(&row.cloid)
                    )
                }
            })
            .collect();
        let text = static_error_reply(0x6e, 0).unwrap().text;
        expected.push(format!(
            "{{\"error\":{}}}",
            serde_json::to_string(&text).unwrap()
        ));
        assert_eq!(
            response_json(Ok(&reply)).unwrap(),
            format!(
                "{{\"status\":\"ok\",\"response\":{{\"type\":\"order\",\"data\":{{\"statuses\":[{}]}}}}}}",
                expected.join(",")
            ),
            "{writer}"
        );
    }
}

#[test]
fn a_single_failed_item_equals_order_rejected() {
    for flag in [0, 1] {
        assert_eq!(
            SuccessReply::from_result(&HandlerResult::<()>::Orders(vec![Err(0x6e)]), flag),
            SuccessReply::from_result(&HandlerResult::<()>::OrderRejected(0x6e), flag)
        );
    }
    // An error text that needs arguments has no reply model, as for OrderRejected.
    let tag = (0..418)
        .find(|&tag| static_error_reply(tag, 0).is_none())
        .unwrap();
    let items = vec![Ok(OrderStatus::WaitingForFill), Err(tag)];
    assert_eq!(
        SuccessReply::from_result(&HandlerResult::<()>::Orders(items), 0),
        None
    );
    assert_eq!(
        SuccessReply::from_result(&HandlerResult::<()>::OrderRejected(tag), 0),
        None
    );
}

#[test]
fn corrupted_projections_miss_the_target() {
    let rows = rows();
    let mut misses = [0; 4];
    for row in &rows {
        let reply = OrderStatusReply::from(placed(row));
        // 1. The opposite tag choice.
        let flipped = if row.tag == 0 {
            OrderStatus::placed(row.oid, row.cloid, None)
        } else {
            OrderStatus::placed(row.oid, row.cloid, Some((0.0, 0.0)))
        };
        misses[0] += usize::from(!reply_matches(&flipped.into(), &row.reply));
        // 2. Quantities swapped and 3. the client order ID dropped.
        if let OrderStatusReply::Filled {
            total_size,
            average_price,
            order_id,
            client_order_id,
        } = reply
        {
            let swapped = OrderStatusReply::Filled {
                total_size: average_price,
                average_price: total_size,
                order_id,
                client_order_id,
            };
            misses[1] += usize::from(!reply_matches(&swapped, &row.reply));
        }
        if row.cloid.is_some() {
            let dropped = OrderStatus::placed(
                row.oid,
                None,
                (row.tag == 0)
                    .then(|| (f64::from_bits(row.words[0]), f64::from_bits(row.words[1]))),
            );
            misses[2] += usize::from(!reply_matches(&dropped.into(), &row.reply));
        }
        // 4. Order ID off by one.
        let shifted = OrderStatus::placed(
            row.oid.wrapping_add(1),
            row.cloid,
            (row.tag == 0).then(|| (f64::from_bits(row.words[0]), f64::from_bits(row.words[1]))),
        );
        misses[3] += usize::from(!reply_matches(&shifted.into(), &row.reply));
    }
    let with_cloid = rows.iter().filter(|row| row.cloid.is_some()).count();
    let swapped_differ = rows
        .iter()
        .filter(|row| row.tag == 0 && row.words[0] != row.words[1])
        .count();
    assert_eq!(misses, [rows.len(), swapped_differ, with_cloid, rows.len()]);
    assert!(swapped_differ >= 30);
    // Equality compares bit patterns: a NaN status equals itself.
    let nan = OrderStatus::placed(1, None, Some((f64::NAN, -0.0)));
    assert_eq!(nan, nan);
    assert_ne!(nan, OrderStatus::placed(1, None, Some((f64::NAN, 0.0))));
}
