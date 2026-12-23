//! RE-004-i3908-pair23-A-spot. Expected output comes from the interpreted
//! #115 selector and capacity helpers, including the native debit rounding.
use node115_assets::{
    Ntl, Pdi, SpotBalanceRow, SpotCreditError, SpotTokenConfig, SpotTransferCreditState, Token,
    Wei,
    quantity_source::{Account, Context, Position, SPECIAL},
    spot_fee::{FeeDex, FeeError, FeePlan, FeeRequest, FeeSource},
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3908-pair23-A-spot/cases.tsv");

fn rows<const N: usize>(s: &str) -> impl Iterator<Item = [&str; N]> {
    s.split(',')
        .filter(|r| *r != "-")
        .map(|r| r.split(':').collect::<Vec<_>>().try_into().unwrap())
}

fn encode(plan: Result<FeePlan, FeeError>) -> String {
    match plan {
        Ok(FeePlan { source, flag }) => {
            let f = u8::from(flag);
            match source {
                FeeSource::Free => format!("1a2/0/{f}"),
                FeeSource::Spot {
                    at_least_one_usdc,
                    token: Token(t),
                    units: Wei(n),
                } => format!("1a2/1/{f}/{}/{t}/{n}", u8::from(at_least_one_usdc)),
                FeeSource::Perp {
                    at_least_one_usdc,
                    pdi: Pdi(p),
                    debit: Ntl(d),
                    units: Wei(n),
                } => format!("1a2/2/{f}/{}/{p}/{d}/{n}", u8::from(at_least_one_usdc)),
            }
        }
        Err(FeeError::Overflow) => "154".into(),
        Err(FeeError::Unpaid { name, attempts }) => {
            let name = name.bytes().map(|b| format!("{b:02x}")).collect::<String>();
            let tried = attempts
                .into_iter()
                .map(|(Token(t), Wei(u))| format!("{t}:{u}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("105/{name}/{tried}")
        }
        Err(FeeError::Metadata(error)) => match error {
            SpotCreditError::OptionUnwrapSpotMeta119 => "unwrap_failed@l1/src/spot_meta.rs:119:33",
            SpotCreditError::SubOverflowSpotMeta1055 => "overflow@l1/src/spot_meta.rs:1055:9",
            SpotCreditError::OptionUnwrapSpotMeta1074 => {
                "unwrap_failed@l1/src/spot_meta.rs:1074:69"
            }
            SpotCreditError::OptionUnwrapSpotMeta1206 => {
                "unwrap_failed@l1/src/spot_meta.rs:1206:57"
            }
            _ => panic!("unexpected metadata exit {error:?}"),
        }
        .into(),
        Err(other) => panic!("unexpected selector failure {other:?}"),
    }
}

#[test]
fn compare_fee_sources_to_node_115() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let [
            name,
            fee,
            flag,
            sent,
            amount,
            quotes,
            balances,
            dexes,
            edits,
            sender,
            expected,
        ]: [&str; 11] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let user = match sender {
            "special" => SPECIAL[0],
            "user" => std::array::from_fn(|i| (i + 1) as u8),
            _ => panic!("unknown sender"),
        };
        let request = FeeRequest {
            user,
            fee_usdc: Ntl(fee.parse().unwrap()),
            sent_token: Token(sent.parse().unwrap()),
            principal: Wei(amount.parse().unwrap()),
            flag: match flag {
                "1" => true,
                "0" => false,
                _ => panic!("invalid flag"),
            },
        };
        let mut state = SpotTransferCreditState::default();
        let names = [
            "USDC", "PURR", "ABC", "HYPE", "ZERO", "BIG", "abc", "", "a:b", "EXCL",
        ];
        let sz = [8, 0, 0, 2, 0, 5, 1, 3, 1, 2];
        let wei = [8, 5, 2, 8, 0, 18, 6, 3, 1, 4];
        for (i, name) in names.into_iter().enumerate() {
            state.tokens.push(SpotTokenConfig {
                name: name.into(),
                sz_decimals: sz[i],
                wei_decimals: wei[i],
                spot_pairs: vec![],
            });
        }
        for [index, sz, wei] in rows(edits) {
            let row = &mut state.tokens[index.parse::<usize>().unwrap()];
            row.sz_decimals = sz.parse().unwrap();
            row.wei_decimals = wei.parse().unwrap();
        }
        state.quote_token_to_status = rows(quotes)
            .map(|[t, s]| (t.parse().unwrap(), s.parse().unwrap()))
            .collect();
        let account = state.spot_users.entry(user).or_default();
        for [t, total, hold] in rows(balances) {
            account.insert(
                t.parse().unwrap(),
                SpotBalanceRow {
                    total: total.parse().unwrap(),
                    hold: hold.parse().unwrap(),
                    entry_ntl: 0,
                },
            );
        }
        let contexts: Vec<_> = rows(dexes)
            .map(|[marker, pdi, token, base, reserve, size]| {
                let size = size.parse().unwrap();
                let positions = if size == 0 {
                    vec![]
                } else {
                    vec![Position {
                        key: 10_000,
                        tag: 0,
                        divisor: 7,
                        size,
                    }]
                };
                let account = Account {
                    base: base.parse().unwrap(),
                    positions,
                };
                let context = Context {
                    accounts: [(user, account)].into(),
                    reserves: [(user, reserve.parse().unwrap())].into(),
                    oracles: vec![13],
                    cap: 4,
                };
                (
                    marker.parse().unwrap(),
                    Pdi(pdi.parse().unwrap()),
                    Token(token.parse().unwrap()),
                    context,
                )
            })
            .collect();
        let dexes: Vec<_> = contexts
            .iter()
            .map(|&(marker, pdi, collateral, ref context)| FeeDex {
                marker,
                pdi,
                collateral,
                context,
            })
            .collect();
        assert_eq!(
            encode(state.select_spot_fee(request, &dexes)),
            expected,
            "{name}"
        );
        count += 1;
    }
    assert_eq!(count, 79);
}
