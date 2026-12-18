//! Projection of the token resolution used by the SpotSend key selector.
//! Only the selector itself is compared. Tables model valid, resolved metadata.
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Spot {
    pub ordinary: BTreeMap<[u8; 16], (String, usize)>,
    pub outcomes: BTreeMap<usize, [usize; 2]>,
}

#[inline(never)]
pub fn token_index(text: &str, spot: &Spot) -> Option<usize> {
    match text {
        "USDC" => return Some(0),
        "PURR" => return Some(1),
        _ => {}
    }
    if let Some((name, hex)) = text.split_once(':') {
        let hex = hex.strip_prefix("0x").unwrap_or(hex);
        let mut digits = hex
            .chars()
            .filter(|c| !matches!(c, ' ' | '\n' | '\r' | '\t'));
        let mut id = [0; 16];
        for byte in &mut id {
            *byte = ((digits.next()?.to_digit(16)? << 4) | digits.next()?.to_digit(16)?) as u8;
        }
        if digits.next().is_some() {
            return None;
        }
        let (expected, index) = spot.ordinary.get(&id)?;
        return (name == expected).then_some(*index);
    }
    let suffix = text.strip_prefix("outcomeToken")?;
    let code = suffix.parse::<usize>().ok()?;
    if code.to_string() != suffix {
        return None;
    }
    spot.outcomes.get(&(code / 10))?.get(code % 10).copied()
}
