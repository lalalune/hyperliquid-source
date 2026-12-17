// Independent Serde model for the four exercised actions. No native layout assumptions.
use action_wire::user::MultiSigPayload;
use rmp_serde::config::BytesMode;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Token {
    name: String,
    sz_decimals: u8,
    wei_decimals: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Annotation {
    category: String,
    description: String,
    display_name: Option<String>,
    keywords: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Spot {
    RegisterToken(Token),
    RegisterToken2 {
        spec: Token,
        max_gas: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        full_name: Option<String>,
    },
    UserGenesis {
        token: u64,
        user_and_wei: Vec<(String, String)>,
        existing_token_and_wei: Vec<(u64, String)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        blacklist_users: Option<Vec<(String, bool)>>,
    },
    Genesis {
        token: u64,
        max_supply: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        no_hyperliquidity: Option<bool>,
    },
    RegisterSpot {
        tokens: (u64, u64),
    },
    RegisterHyperliquidity {
        spot: u64,
        start_px: String,
        order_sz: String,
        n_orders: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        n_seeded_levels: Option<u64>,
    },
    RequestEvmContract {
        token: u64,
        address: String,
        evm_extra_wei_decimals: i8,
    },
    SetFullName {
        token: u64,
        full_name: String,
    },
    SetTokenAnnotation {
        token: u64,
        annotation: Annotation,
    },
    SetDeployerTradingFeeShare {
        token: u64,
        share: String,
    },
    SetDeployerLabel {
        label: String,
    },
    EnableFreezePrivilege {
        token: u64,
    },
    FreezeUser {
        token: u64,
        user: String,
        freeze: bool,
    },
    RevokeFreezePrivilege {
        token: u64,
    },
    EnableQuoteToken {
        token: u64,
    },
    DisableQuoteToken {
        token: u64,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Action {
    Noop,
    SpotDeploy(Spot),
    TwapCancel { a: u32, t: u64 },
    UpdateIsolatedMargin { asset: u32, is_buy: bool, ntli: i64 },
}

fn force(tuple: impl Serialize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut se = rmp_serde::Serializer::new(&mut buf)
        .with_struct_map()
        .with_bytes(BytesMode::ForceAll);
    tuple.serialize(&mut se).unwrap();
    buf
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize)]
struct Address(String);

fn main() {
    // Check that the positive controls really can choose a bin marker.
    assert_eq!(force((0u8, 1u8, 127u8)), [0x93, 0, 1, 127]);
    assert_eq!(force((0u8, 1u8, 128u8)), [0xc4, 3, 0, 1, 128]);
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let user = Address(format!("0x{}", hex(&payload.payload_multi_sig_user)));
    let signer = Address(format!("0x{}", hex(&payload.outer_signer)));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let named: Vec<u8> = (0..line.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&line[n..n + 2], 16).unwrap())
            .collect();
        let action: Action = rmp_serde::from_slice(&named).unwrap();
        let tuple = (&user, &signer, &action);
        let normal = rmp_serde::to_vec_named(&tuple).unwrap();
        assert_eq!(normal, payload.encode_l1(&named));
        assert_eq!(force(tuple), normal);
        println!("{}", hex(&normal));
        for (a, b) in [(127u8, 128u8), (255u8, 0u8)] {
            println!("{}", hex(&force((a, b, &action))));
        }
    }
}
