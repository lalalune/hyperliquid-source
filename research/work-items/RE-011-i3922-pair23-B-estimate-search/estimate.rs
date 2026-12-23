// MIT. Independent arithmetic probe for RE-011 #3922, node #115.
// The driver is a callback. This probe never invokes an EVM.
use std::io::{self, BufRead};

#[derive(Copy, Clone)]
struct Gas(u64, u64, u64);

impl Gas {
    fn net(self) -> u64 {
        self.0.saturating_sub(self.1).max(self.2)
    }
    fn trial(self) -> u64 {
        let refund = if self.0.saturating_sub(self.1) < self.2 {
            0
        } else {
            self.1
        };
        self.net()
            .saturating_add(refund)
            .saturating_add(2300)
            .saturating_mul(64)
            / 63
    }
}

#[derive(Clone, Copy)]
enum Driver<'a> {
    Success(Gas),
    Revert(Gas, &'a str),
    Halt(Gas, usize),
    Api(u64),
}

fn halt(reason: usize, gas: u64) -> String {
    let tag = [17, 19, 18, 20, 21][reason];
    format!("15,{tag},{gas}")
}

fn estimate<'a>(
    initial: u64,
    ceiling: u64,
    retry: bool,
    fast: bool,
    mut probe: impl FnMut(&str, u64) -> Driver<'a>,
) -> String {
    use Driver::*;
    if fast && matches!(probe("fast", 21_000), Success(_)) {
        return "37,21000".into();
    }
    let first = match probe("upper", initial) {
        Success(gas) => gas,
        Api(8) => return format!("15,6,{initial}"),
        Halt(_, reason) => return halt(reason, initial),
        Revert(_, _) | Api(9 | 10) if retry => {
            return match probe("retry", ceiling) {
                Success(_) => format!("15,17,{initial}"),
                Revert(_, data) => format!("15,22,{data}"),
                Halt(_, reason) => halt(reason, initial),
                Api(tag) => format!("15,{tag}"),
            };
        }
        Revert(_, data) => return format!("15,22,{data}"),
        Api(tag) => return format!("15,{tag}"),
    };
    let mut high = initial;
    let mut low = first.net().saturating_sub(1);
    let trial = first.trial();
    let sample = if trial < high {
        match probe("trial", trial) {
            Api(tag) => return format!("15,{tag}"),
            Success(gas) => {
                high = trial;
                gas
            }
            Revert(gas, _) | Halt(gas, _) => {
                low = trial;
                gas
            }
        }
    } else {
        first
    };
    let mut next = high.midpoint(low).min(sample.net().saturating_mul(3));
    while high.saturating_sub(low) > 1 && ((high - low) as f64 / high as f64) >= 0.015 {
        match probe("bisect", next) {
            Success(_) | Api(9 | 10) => high = next,
            Revert(_, _) | Halt(_, _) | Api(8) => low = next,
            Api(tag) => return format!("15,{tag}"),
        }
        next = high.midpoint(low);
    }
    format!("37,{high}")
}

// The fixture supplies callback outcomes at each site, independently of probe selection.
fn replay(line: &str) -> String {
    let f: Vec<_> = line.split_whitespace().collect();
    let val = |i: usize| f[i].parse::<u64>().unwrap();
    let get = |i: usize| (f[i] != "-").then(|| val(i));
    let ceiling = val(0).min(get(1).unwrap_or(u64::MAX)).min(30_000_000);
    let request = get(2);
    if f[4] == "err" {
        return "15,5 -".into();
    }
    let mut initial = ceiling.min(val(3)).min(request.unwrap_or(u64::MAX));
    if let Some(allowance) = get(4) {
        initial = initial.min(allowance);
    }
    let fast = val(5) == 0 && matches!(f[6], "empty" | "missing");
    let retry = request.is_some() || val(7) != 0;
    let mut trace = Vec::new();
    let reply = estimate(initial, ceiling, retry, fast, |site, gas| {
        assert!(trace.len() < 100);
        let idx = match site {
            "fast" => 16,
            "upper" => 17,
            "retry" => 18,
            "trial" => 19,
            "bisect" => 20,
            _ => unreachable!(),
        };
        let kind = match f[idx] {
            "-" if gas < val(8) => "revert",
            "-" => "ok",
            status => status,
        };
        trace.push(format!("{site}/{gas}/{kind}"));
        let words = if site == "trial" {
            Gas(val(13), val(14), val(15))
        } else {
            Gas(val(10), val(11), val(12))
        };
        match kind {
            "ok" => Driver::Success(words),
            "revert" => Driver::Revert(words, f[if site == "retry" { 22 } else { 21 }]),
            "halt" => Driver::Halt(words, val(9) as usize),
            s => Driver::Api(s.strip_prefix("api").unwrap().parse().unwrap()),
        }
    });
    format!("{reply} {}", trace.join(","))
}

fn main() {
    for line in io::stdin().lock().lines() {
        println!("{}", replay(&line.unwrap()));
    }
}
