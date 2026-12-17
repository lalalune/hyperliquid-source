// Independently authored MIT research model. No target code is executed.
#![forbid(unsafe_code)]
use std::io::{self, Write};

// Already-computed values for nested serializers outside this packet's scope.
#[derive(Clone)]
pub enum Json { Null, Bool(bool), UInt(u64), Text(String), Array(Vec<Json>), Object(Vec<(&'static str, Json)>) }
fn text(s: &str) -> Json { Json::Text(s.into()) }
impl Json {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Null => out.write_all(b"null"),
            Self::Bool(b) => out.write_all(if *b { b"true" } else { b"false" }),
            Self::UInt(n) => write!(out, "{n}"),
            Self::Text(s) => {
                out.write_all(b"\"")?;
                for c in s.chars() {
                    match c {
                        '"' => out.write_all(b"\\\"")?, '\\' => out.write_all(b"\\\\")?,
                        '\n' => out.write_all(b"\\n")?, '\r' => out.write_all(b"\\r")?,
                        '\t' => out.write_all(b"\\t")?, '\u{8}' => out.write_all(b"\\b")?,
                        '\u{c}' => out.write_all(b"\\f")?,
                        c if c < ' ' => write!(out, "\\u{:04x}", c as u32)?,
                        c => write!(out, "{c}")?,
                    }
                }
                out.write_all(b"\"")
            },
            Self::Array(items) => {
                out.write_all(b"[")?;
                for (i, value) in items.iter().enumerate() { if i != 0 { out.write_all(b",")?; } value.write(out)?; }
                out.write_all(b"]")
            },
            Self::Object(fields) => {
                out.write_all(b"{")?;
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i != 0 { out.write_all(b",")?; }
                    text(key).write(out)?; out.write_all(b":")?; value.write(out)?;
                }
                out.write_all(b"}")
            }
        }
    }
}
#[derive(Clone)]
pub struct Escrow { pub coin: String, pub token: u64, pub total_text: String }
impl Escrow {
    fn value(&self) -> Json { Json::Object(vec![("coin", text(&self.coin)), ("token", Json::UInt(self.token)), ("total", text(&self.total_text))]) }
}
#[derive(Default)]
pub struct Spot {
    pub margin_enabled: bool,
    pub balances: Vec<Json>, // independent balance writer remains outside this model
    pub escrows: Vec<Escrow>,
    pub ratio_text: Option<String>, // already formatted binary64 text
    pub maps: [Option<Vec<(u64, String)>>; 3],
}
impl Spot {
    pub fn visible_in_web_data2(&self) -> bool { !self.balances.is_empty() || !self.escrows.is_empty() }
    pub fn value(&self) -> Json {
        let mut fields = Vec::new();
        if self.margin_enabled { fields.push(("portfolioMarginEnabled", Json::Bool(true))); }
        fields.push(("balances", Json::Array(self.balances.clone())));
        if !self.escrows.is_empty() { fields.push(("evmEscrows", Json::Array(self.escrows.iter().map(Escrow::value).collect()))); }
        if let Some(ratio) = &self.ratio_text { fields.push(("portfolioMarginRatio", text(ratio))); }
        for (name, map) in ["tokenToPortfolioBorrowRatio", "tokenToPortfolioSupplyRatio", "tokenToAvailableAfterMaintenance"].into_iter().zip(&self.maps) {
            if let Some(map) = map {
                fields.push((name, Json::Array(map.iter().map(|(key, val)| Json::Array(vec![Json::UInt(*key), text(val)])).collect())));
            }
        }
        Json::Object(fields)
    }
}
pub const REQUIRED: [&str; 13] = ["clearinghouseState", "leadingVaults", "totalVaultEquity", "openOrders", "agentAddress", "agentValidUntil", "cumLedger", "meta", "assetCtxs", "serverTime", "isVault", "user", "twapStates"];
pub struct WebData2 {
    pub computed: [Json; 13],
    pub spot: Spot,
    pub spot_contexts: Vec<Json>,
    pub dusting_opt_out: bool,
    pub capped_perps: Vec<String>,
}
impl WebData2 {
    pub fn value(&self) -> Json {
        let mut fields: Vec<_> = REQUIRED.into_iter().zip(self.computed.iter().cloned()).collect();
        if self.spot.visible_in_web_data2() { fields.push(("spotState", self.spot.value())); }
        if !self.spot_contexts.is_empty() { fields.push(("spotAssetCtxs", Json::Array(self.spot_contexts.clone()))); }
        if self.dusting_opt_out { fields.push(("optOutOfSpotDusting", Json::Bool(true))); }
        if !self.capped_perps.is_empty() { fields.push(("perpsAtOpenInterestCap", Json::Array(self.capped_perps.iter().map(|x| text(x)).collect()))); }
        Json::Object(fields)
    }
}
// Exhaustive combinatorial fixtures: 3^3 map states x 16 inner flags x 8 outer flags.
// Payloads are deliberate synthetic values, not claims about synchronized node state.
fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for maps in 0..27 {
        for inner in 0..16 {
            for outer in 0..8 {
                let mut spot = Spot { margin_enabled: inner & 1 != 0, ratio_text: if inner & 2 != 0 { Some("0".into()) } else { None }, ..Spot::default() };
                if inner & 4 != 0 { spot.balances.push(Json::Object(vec![("synthetic", Json::Bool(true))])); }
                if inner & 8 != 0 { spot.escrows = vec![Escrow { coin: "quote\"\\\n雪\u{0}".into(), token: u64::MAX, total_text: "-0".into() }, Escrow { coin: "".into(), token: 0, total_text: "0".into() }]; }
                let mut digits = maps;
                for item in &mut spot.maps {
                    *item = match digits % 3 { 0 => None, 1 => Some(Vec::new()), _ => Some(vec![(u64::MAX, "1".into()), (0, "0".into())]) };
                    digits /= 3;
                }
                let computed = std::array::from_fn(|i| match i { 2 | 6 => text("0"), 4 | 5 => Json::Null, 9 => Json::UInt(u64::MAX), 10 => Json::Bool(false), 11 => text("0x0000000000000000000000000000000000000000"), _ => Json::Array(vec![]) });
                let model = WebData2 { computed, spot, spot_contexts: if outer & 1 != 0 { vec![Json::Object(vec![])] } else { vec![] }, dusting_opt_out: outer & 2 != 0, capped_perps: if outer & 4 != 0 { vec!["BTC".into(), "quote\"\\雪".into()] } else { vec![] } };
                Json::Array(vec![model.value(), model.spot.value()]).write(&mut output)?;
                output.write_all(b"\n")?;
            }
        }
    }
    output.flush()
}
#[cfg(test)]
mod tests {
    use super::*;
    struct FailAt { remaining: usize }
    impl Write for FailAt {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 { return Err(io::Error::other("fixture failure")); }
            let n = self.remaining.min(data.len()); self.remaining -= n; Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    #[test]
    fn errors_propagate_at_every_output_byte() {
        let value = Json::Object(vec![("control", text("\0\u{8}\u{c}\n\r\t\"\\雪")), ("max", Json::UInt(u64::MAX))]);
        let mut expected = Vec::new(); value.write(&mut expected).unwrap();
        for remaining in 0..expected.len() { assert!(value.write(&mut FailAt { remaining }).is_err()); }
        value.write(&mut FailAt { remaining: expected.len() }).unwrap();
    }
}
