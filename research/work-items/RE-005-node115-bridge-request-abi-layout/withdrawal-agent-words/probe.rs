use node115_bridge_request_abi::WithdrawalTracker;
use std::io::{self, Read, Write};

fn main() {
    let mut w = io::BufWriter::new(io::stdout().lock());
    for case in io::stdin()
        .lock()
        .bytes()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .chunks_exact(98)
    {
        let mut calls = 0;
        let result = WithdrawalTracker::withdrawal_structure(
            case[..33].try_into().unwrap(),
            &case[98 - case[97] as usize..],
            case[33..65].try_into().unwrap(),
            |bytes| {
                calls += 1;
                if calls == 1 {
                    w.write_all(bytes).unwrap();
                    case[65..97].try_into().unwrap()
                } else {
                    assert_eq!(calls, 2);
                    w.write_all(bytes).unwrap();
                    bytes[23..55].try_into().unwrap()
                }
            },
        );
        assert_eq!(calls, if case[0] == 1 { 0 } else { 2 });
        let converted = WithdrawalTracker::withdrawal_conversion(
            &[9; 32],
            &result,
            |e| e[34..].try_into().unwrap(),
            |x| *x,
            |_| [7; 24],
        );
        w.write_all(&result).unwrap();
        w.write_all(&converted.unwrap_or([255; 33])).unwrap();
    }
}
