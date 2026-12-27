// MIT. Standalone scalar projection of the ordinary spot balance row.
struct Token {
    wei_decimals: u8,
}

fn corrected(token: &Token) -> f64 {
    let unit: f64 = (0..token.wei_decimals).fold(1.0, |v, _| v * 10.0);
    unit
}

fn baseline(token: &Token) -> f64 {
    let unit: f64 = format!("1e{}", token.wei_decimals)
        .parse()
        .expect("a power of ten");
    unit
}

fn main() {
    for d in 0..=255 {
        let token = Token { wei_decimals: d };
        for unit in [baseline(&token), corrected(&token)] {
            print!("{:016x}", unit.to_bits());
            for total in [
                0_u64,
                1,
                499999999999999,
                500000000000000,
                500000000000001,
                5000000000000000,
                150000000000000000,
                u64::MAX,
            ] {
                let value = total as f64 / unit;
                let fixed = format!("{value:.10}");
                let trimmed = fixed.trim_end_matches('0');
                let suffix = if trimmed.ends_with('.') { "0" } else { "" };
                print!(" {:016x}={trimmed}{suffix}", value.to_bits());
            }
            println!();
        }
    }
}
