/// Test double for the already studied 0x38bebf0. Rows are never dereferenced.
/// The caller has no knowledge of the selected response or recorded arguments.
type Words = (i64, u64, i64, u32, bool);
#[derive(Default)]
struct Probe {
    calls: Vec<(usize, usize, [u8; 20], u64)>,
    response: Option<Result<Words, String>>,
}
static PROBE: std::sync::Mutex<Probe> = std::sync::Mutex::new(Probe {
    calls: Vec::new(),
    response: None,
});

#[inline(never)]
fn position(rows: &[clearinghouses::Dex], user: UserAddress, n: u64) -> Result<Words, String> {
    let mut state = PROBE.lock().unwrap();
    state
        .calls
        .push((rows.as_ptr() as usize, rows.len(), user.0, n));
    state.response.take().expect("unexpected second call")
}

fn bytes(text: &str) -> Vec<u8> {
    if text == "-" {
        return vec![];
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    use std::io::BufRead;
    let dexes = Clearinghouses(vec![clearinghouses::Dex {
        unread_000: [0; 2],
        asset_count: 0,
        unread_018: [0; 38],
        rows: vec![],
        unread_160: [0; 118],
    }]);
    let ctx = ReadContext {
        unread_00: 0,
        dexes: &dexes,
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let callback = match parts.next() {
            Some("16") => read_narrow,
            Some("32") => read_wide,
            _ => panic!("bad width"),
        };
        let input = bytes(parts.next().unwrap());
        let gas = parts.next().unwrap().parse().unwrap();
        let response = match parts.next().unwrap() {
            "err" => Err("position refused".to_owned()),
            a => Ok((
                a.parse().unwrap(),
                parts.next().unwrap().parse().unwrap(),
                parts.next().unwrap().parse().unwrap(),
                parts.next().unwrap().parse().unwrap(),
                parts.next().unwrap() == "1",
            )),
        };
        assert_eq!(parts.next(), None);
        PROBE.lock().unwrap().response = Some(response);
        let output = std::hint::black_box(callback)(&ctx, &input, gas);
        let mut state = PROBE.lock().unwrap();
        match &state.calls[..] {
            [] => print!("- "),
            [(ptr, len, user, key)] => {
                assert_eq!((*ptr, *len), (dexes.0.as_ptr() as usize, dexes.0.len()));
                print!("{}@{} ", hex(user), key);
            }
            _ => panic!("repeated lookup"),
        }
        state.calls.clear();
        match output {
            Ok(out) => println!("{} {}", out.gas_used, hex(&out.bytes)),
            Err(Halt::OutOfGas) => println!("gas"),
            Err(Halt::Other(text)) => println!("error {text}"),
            Err(_) => panic!("unknown halt"),
        }
    }
}
