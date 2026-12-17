use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, BufRead},
};
use weights::*;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [mode, policy, flags, same, delta, avail, present, bits, n] =
            std::array::from_fn(|_| f.next().unwrap());
        let vault = std::array::from_fn(|_| f.next().unwrap() as u8);
        let amounts: Vec<_> = f.map(|v| v as i64).collect();
        let leader = [7; 20];
        let source = if same == 1 { leader } else { [8; 20] };
        let mut map = BTreeMap::from([(
            [8; 20],
            Value {
                ratio: 1.,
                tail: [0; 40],
            },
        )]);
        if present != 0 {
            map.insert(
                leader,
                Value {
                    ratio: f64::from_bits(bits),
                    tail: [0; 40],
                },
            );
        }
        let children: Vec<_> = (1..=n).map(|i| [i as u8; 20]).collect();
        let t = Transfer {
            vault,
            source,
            leader,
            mode,
            policy: policy as u8,
            flags: flags as u8,
            children: &children,
            delta: delta as i64,
        };
        let trace = RefCell::new(String::from("-"));
        let result = t.admit_by_address(
            &map,
            |k| {
                let k = if k == vault { [0; 20] } else { k };
                trace.borrow_mut().push(char::from(b'0' + k[0]));
                Ok::<_, ()>(amounts[k[0] as usize])
            },
            |k| {
                assert_eq!(k, source);
                trace.borrow_mut().push('A');
                Ok(avail)
            },
            |e| {
                trace.borrow_mut().push(match e {
                    AdmissionEvent::ChildOverflow => 'C',
                    AdmissionEvent::LeaderTotalOverflow => 'T',
                    AdmissionEvent::Log(0x34) => 'L',
                    _ => panic!(),
                })
            },
        );
        let output = match result {
            Ok(saved) => format!("ok{}", saved.initial()),
            Err(AdmissionStop::Rejected(code)) => format!("err{code}"),
            Err(AdmissionStop::NegativeAmountPanic) => "panic".into(),
            _ => panic!(),
        };
        println!("{} {}", output, trace.into_inner());
    }
}
