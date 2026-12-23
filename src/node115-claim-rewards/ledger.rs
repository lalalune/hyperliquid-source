use super::{
    ClaimEvent,
    alloc::{format, string::String, vec::Vec},
};

const DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(b"\"0x");
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)]);
        out.push(DIGITS[usize::from(b & 15)]);
    }
    out.push(b'"');
}

fn quoted(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    for b in value.bytes() {
        match b {
            b'"' | b'\\' => out.extend_from_slice(&[b'\\', b]),
            8 => out.extend_from_slice(b"\\b"),
            9 => out.extend_from_slice(b"\\t"),
            10 => out.extend_from_slice(b"\\n"),
            12 => out.extend_from_slice(b"\\f"),
            13 => out.extend_from_slice(b"\\r"),
            0..=31 => {
                out.extend_from_slice(b"\\u00");
                out.push(DIGITS[(b >> 4) as usize]);
                out.push(DIGITS[(b & 15) as usize]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn amount(x: f64) -> String {
    let mut value = format!("{x:.10}");
    while value.ends_with('0') && !value.ends_with(".0") {
        value.pop();
    }
    if value == "-0.0" {
        value.remove(0);
    }
    value
}

impl ClaimEvent {
    /// Append the claim LedgerUpdate object. The calendar callback supplies
    /// the two display strings from the event's date and time words.
    /// The rolling writer supplies the separate line terminator.
    pub fn encode_ledger<E>(
        &self,
        out: &mut Vec<u8>,
        calendar: impl FnOnce([u8; 4], [u8; 8]) -> Result<(String, String), E>,
    ) -> Result<(), E> {
        let (date, time) = calendar(
            self.state_bytes[..4].try_into().unwrap(),
            self.state_bytes[4..].try_into().unwrap(),
        )?;
        out.extend_from_slice(br#"{"time":"#);
        quoted(out, &format!("{date}T{time}"));
        out.extend_from_slice(br#","hash":"#);
        hex(out, &self.context);
        out.extend_from_slice(br#","inner":{"LedgerUpdate":{"users":["#);
        for (i, user) in self.recipients.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            hex(out, user);
        }
        out.extend_from_slice(br#"],"delta":{"type":"rewardsClaim","amount":"#);
        quoted(out, &amount(self.quantity));
        out.extend_from_slice(br#","token":"#);
        quoted(out, &self.label);
        out.extend_from_slice(b"}}}}");
        Ok(())
    }
}
