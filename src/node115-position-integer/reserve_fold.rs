//! #115 0x446bdd0 after account selection. Diagnostics may return.
//! The independent account lookup and the later reserve read are distinct.
pub type Address = [u8; 20];

#[derive(Debug, PartialEq)]
pub enum Stop {
    Image,
    Bounds(usize),
    Product,
    Division,
    Requirement,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Value,
    Required,
    Magnitude,
    Difference,
}

fn accumulate(total: &mut u64, add: u64, event: Event, report: &mut impl FnMut(Event)) {
    *total = total.checked_add(add).unwrap_or_else(|| {
        report(event);
        u64::MAX
    });
}

/// Rows are in forward cursor order. The reserve reader receives the
/// original address only after the signed requirement conversion succeeds.
pub fn quantity(
    address: Address,
    mut value: i64,
    rows: impl IntoIterator<Item = Result<(u64, [u8; 60]), Stop>>,
    marks: &[selection::MarkRow],
    cap: u8,
    reserve: impl FnOnce(Address) -> Option<u64>,
    mut report: impl FnMut(Event),
) -> Result<i64, Stop> {
    let mut required = 0;
    let mut magnitude = 0;
    for row in rows {
        let (key, p) = row?;
        if p[..4] != [0; 4] {
            continue;
        }
        let index = (key % 10000) as usize;
        let mark = marks.get(index).ok_or(Stop::Bounds(index))?;
        let price = i64::from_le_bytes(mark[32..40].try_into().unwrap());
        if price < 0 {
            return Err(Stop::Product);
        }
        let size = i64::from_le_bytes(p[16..24].try_into().unwrap());
        let product = price.checked_mul(size).ok_or(Stop::Product)?;
        let n = product.unsigned_abs();
        let divisor = u32::from_le_bytes(p[4..8].try_into().unwrap()).min(u32::from(cap));
        let amount = n.checked_div(u64::from(divisor)).ok_or(Stop::Division)?;
        value = value.checked_add(product).unwrap_or_else(|| {
            report(Event::Value);
            value.saturating_add(product)
        });
        accumulate(&mut required, amount, Event::Required, &mut report);
        accumulate(&mut magnitude, n, Event::Magnitude, &mut report);
    }
    let cost = i64::try_from(required).map_err(|_| Stop::Requirement)?;
    let difference = value.checked_sub(cost).unwrap_or_else(|| {
        report(Event::Difference);
        i64::MIN
    });
    let held = if quantity_source::SPECIAL.contains(&address) {
        0
    } else {
        reserve(address).unwrap_or(0)
    };
    Ok((difference.max(0) as u64).saturating_sub(held) as i64)
}
