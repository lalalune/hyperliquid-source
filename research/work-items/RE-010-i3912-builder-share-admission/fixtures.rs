// Offline synthetic fixtures. Address, spot and clearinghouse rows are fixed-width hex.
fn main() {
    use std::io::{self, BufRead};
    use types::{SpotUser, UserState};

    fn parse(s: &str) -> Address {
        assert_eq!(s.len(), 40);
        let bytes: [u8; 20] =
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap());
        Address::from(bytes)
    }
    fn keys(s: &str) -> Vec<Address> {
        if s == "-" {
            return vec![];
        }
        assert_eq!(s.len() % 40, 0);
        (0..s.len())
            .step_by(40)
            .map(|i| parse(&s[i..i + 40]))
            .collect()
    }
    fn house(s: &str) -> Clearinghouse {
        Clearinghouse {
            head: [0; 12],
            user_states: keys(s)
                .into_iter()
                .map(|k| (k, UserState([0; 15])))
                .collect(),
            tail: [0; 0x510 - 0x60 - 0x48],
        }
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let primary = parse(words.next().unwrap());
        let exchange = Exchange {
            head: [0; 0x3f0],
            spot_users: keys(words.next().unwrap())
                .into_iter()
                .map(|k| (k, SpotUser([0; 10])))
                .collect(),
            mid: [0; 0x7c0 - 0x438],
            aux: (),
            clearinghouses: vec![house(words.next().unwrap()), house(words.next().unwrap())],
        };
        let rows: Vec<_> = words
            .map(|w| {
                let (s, address) = w.split_once(':').unwrap();
                Row {
                    share: s.parse().unwrap(),
                    builder: parse(address),
                }
            })
            .collect();
        let status = match validate_shares(&primary, &rows, &exchange) {
            Ok(()) => 418,
            Err(Error::E317) => 317,
            Err(Error::E318) => 318,
            Err(Error::E319) => 319,
            Err(Error::E320) => 320,
            Err(_) => panic!("unexpected status"),
        };
        println!("{status}");
    }
}
