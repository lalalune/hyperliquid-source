use node115_certificate_caller::{SignedGates, replay_signed};
use node115_nested_certificate_decision::stake::StakeMap;
use std::{cell::RefCell, io::BufRead};
fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
struct Failure<'a>(&'a RefCell<Vec<&'static str>>);
impl Drop for Failure<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("err_drop")
    }
}
struct Case<'a> {
    block: &'a [u8; 376],
    map: StakeMap,
    round: u64,
    provider: Vec<u8>,
    addr: Vec<u8>,
    rules: Vec<u8>,
    log: &'a RefCell<Vec<&'static str>>,
}
impl<'a> SignedGates for Case<'a> {
    type RecoveryError = Failure<'a>;
    fn stakes(&self, s: u64, r: u64) -> Result<&StakeMap, [u8; 72]> {
        self.log.borrow_mut().push("stakes");
        assert_eq!((s, r), (0xfedc, self.round));
        if self.provider[0] == 46 {
            Ok(&self.map)
        } else {
            Err(self.provider[..].try_into().unwrap())
        }
    }
    fn digest_zero(&self, b: &[u8; 376]) -> [u8; 32] {
        assert!(std::ptr::eq(b, self.block));
        self.log.borrow_mut().push("digest");
        [71; 32]
    }
    fn recover(&self, sig: &[u8; 65], h: [u8; 32]) -> Result<[u8; 20], Self::RecoveryError> {
        assert_eq!(sig, &self.block[304..369]);
        assert_eq!(h, [71; 32]);
        self.log.borrow_mut().push("recover");
        self.addr[..].try_into().map_err(|_| Failure(self.log))
    }
    fn rules(&self, o: &mut [u8; 72], b: &[u8; 376], s: u64) {
        assert_eq!(s, 0xfedc);
        assert!(std::ptr::eq(b, self.block));
        self.log.borrow_mut().push("verify");
        o[..self.rules.len()].copy_from_slice(&self.rules);
    }
}
fn main() {
    let mut n = 0;
    for line in std::io::stdin().lock().lines() {
        let l = line.unwrap();
        let a: Vec<_> = l.split_whitespace().collect();
        let log = RefCell::new(vec![]);
        let b: [u8; 376] = bytes(a[0]).try_into().unwrap();
        let c = Case {
            block: &b,
            map: if a[8] == "ring" {
                use node115_stake_predicate::Row;
                let cap: usize = a[9].parse().unwrap();
                let head: usize = a[10].parse().unwrap();
                let mut rows = vec![
                    Row {
                        key: [0; 20],
                        weight: 0
                    };
                    cap
                ];
                let keys = bytes(a[7]);
                for (i, key) in keys.chunks(20).enumerate() {
                    rows[(head + i) % cap].key = key.try_into().unwrap();
                }
                StakeMap::ring(rows, head, keys.len() / 20).unwrap()
            } else {
                StakeMap::tree(bytes(a[7]).chunks(20).map(|k| (k.try_into().unwrap(), 0)))
            },
            round: a[1].parse().unwrap(),
            provider: bytes(a[2]),
            addr: bytes(a[3]),
            rules: bytes(a[4]),
            log: &log,
        };
        let mut o = [0xa5; 72];
        replay_signed(&mut o, &b, 0xfedc, &c);
        assert_eq!(o[..], bytes(a[5]), "row {n}");
        assert_eq!(log.borrow().join(","), a[6]);
        n += 1;
    }
    assert_eq!(n, 2928);
    println!("{n} complete signed records, rounds and callback traces");
}
