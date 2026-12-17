use exchange::assets::{MetaError, SpotPairMeta, Token};
use exchange::clock::ExchangeTime;
use exchange::stake_requirement::{
    count_spot_quote_token_units, spot_quote_stake_entries, Chain, SpotStakeToken,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::io::{self, BufRead};

fn key(id: u64) -> [u8; 20] {
    let mut address = [id as u8; 20];
    if id == 3 {
        address[..19].fill(1);
    }
    address
}

fn main() {
    const NAMES: [&str; 7] = ["ABC", "USDT0", "USDT", "USDT1", "USDT00", "usdt0", "XSDT0"];
    const EPOCH: u64 = (1 << 33) + 13;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut read = || fields.next().unwrap();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][read() as usize];
        let user = key(read());
        let validator = read();
        let now = ExchangeTime::from_words([read() as u32, 60, read() as u32]).unwrap();
        let mut validators = SnapshotStore::new(EPOCH);
        if validator != 0 {
            validators.insert_snapshot(EpochSnapshot {
                epoch: if validator == 3 { 13 } else { EPOCH },
                entries: vec![ValidatorEntry {
                    key: [0; 32],
                    signer: if validator == 2 { key(3) } else { user },
                    hot_address: [0; 20],
                    stake: 0,
                }],
            });
        }
        let mut tokens = vec![
            SpotStakeToken {
                name: "",
                deployer: None,
                disabled: None,
                disabled_at_secs: None
            };
            read() as usize
        ];
        let pairs: Vec<_> = (0..read())
            .map(|i| SpotPairMeta {
                base: Token(20 + i),
                quote: Token(read()),
            })
            .collect();
        for _ in 0..read() {
            let id = read() as usize;
            let name = NAMES[read() as usize];
            let deployer = match read() {
                0 => None,
                n => Some(key(n)),
            };
            let disabled = match read() {
                0 => Some(false),
                1 => Some(true),
                2 => None,
                _ => unreachable!(),
            };
            let disabled_at_secs = match read() {
                0 => None,
                date => Some(ExchangeTime::from_words([date as u32, 60, 500]).unwrap()),
            };
            tokens[id] = SpotStakeToken {
                name,
                deployer,
                disabled,
                disabled_at_secs,
            };
        }
        assert_eq!(fields.next(), None);
        match spot_quote_stake_entries(chain, user, &pairs, &tokens, &validators) {
            Err(MetaError::SpotTokenOutOfBounds { .. }) => println!("missing"),
            Err(other) => panic!("{other:?}"),
            Ok(entries) => {
                let rows = entries.values().copied().collect::<Vec<_>>();
                print!("{}", count_spot_quote_token_units(now, &rows));
                for token in entries.keys() {
                    print!(" {}", token.0);
                }
                println!();
            }
        }
    }
}
