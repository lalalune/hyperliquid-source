//! RE-010. Read only the node #115 interpreter columns as expected decisions.
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    evm_pending::{PendingPools, Rejection, Transaction},
    schedule_cancel::Moment,
    selection::{ActionView, Admission, DispatchError, HandlerContext, HandlerResult},
};

const GUARD: &str =
    include_str!("../../../research/work-items/RE-010-node115-i3924-step2-b/paths.tsv");
const LINKS: &str =
    include_str!("../../../research/work-items/RE-010-node115-evm-pending-pools/links.tsv");

fn transaction(row: &[u128]) -> Transaction {
    let &[tag, id, nonce, fee, tip] = row else {
        panic!("transaction width")
    };
    let mut bytes = [0; 32];
    bytes[16..].copy_from_slice(&id.to_be_bytes());
    Transaction {
        id: bytes,
        nonce: nonce.try_into().unwrap(),
        fee,
        priority_fee: (tag >= 2).then_some(tip),
    }
}

fn time(selector: u128) -> Moment {
    let epoch = 719_163;
    match selector {
        9 => Moment::maximum(),
        3 => Moment::new(epoch + 1, 60, 0).unwrap(),
        4 => Moment::new(epoch, 59, 0).unwrap(),
        5 => Moment::new(epoch, 61, 0).unwrap(),
        n => Moment::new(epoch, 60, n.try_into().unwrap()).unwrap(),
    }
}

fn result(code: &str, flag: u8) -> Result<u8, Rejection> {
    match code {
        "0" => Ok(flag),
        "38" => Err(Rejection::Duplicate),
        "42" => Err(Rejection::Underpriced),
        _ => panic!("unexpected guard result {code}"),
    }
}

#[test]
fn matches_all_three_pending_guard_paths() {
    let mut sender = [0; 20];
    sender[19] = 3;
    let mut count = 0;
    for line in GUARD.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let v: Vec<u128> = fields[1]
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut state = TradingState::default();
        if v[1] != 2 {
            state.evm_users.insert(sender, v[1].try_into().unwrap());
        }
        let mut pools = PendingPools::default();
        let selected = match fields[2] {
            "0x2240" => &mut pools.small,
            "0x25f0" => &mut pools.big,
            _ => panic!("bad pool"),
        };
        let mut key = sender;
        key[19] += (v[0] % 2) as u8;
        selected.insert(
            key,
            v[8..]
                .chunks(6)
                .map(|r| (time(r[0]), transaction(&r[1..])))
                .collect(),
        );
        let now = if v[2] == 1 {
            Moment::maximum()
        } else {
            Moment::new(719_164, 60, 1).unwrap()
        };
        let got = state.check_pending_evm(&pools, sender, now, &transaction(&v[3..8]));
        assert_eq!(
            fields[3],
            if got.is_err() { "0x160" } else { "0x0" },
            "{}",
            fields[0]
        );
        for code in &fields[5..8] {
            assert_eq!(got, result(code, u8::from(v[1] == 1)), "{}", fields[0]);
            count += 1;
        }
    }
    assert_eq!(count, 1842);
}

fn modify(state: &mut TradingState, writer: Address, enabled: bool, payload: u8) {
    let mut action = [0; 12];
    action[0] = 0x86 + 65;
    action[8] = payload;
    let mut admission = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &Default::default(),
        restricted: &Default::default(),
        state,
        accounts: &mut Default::default(),
    };
    let ctx = HandlerContext {
        evm_enabled: enabled,
        ..Default::default()
    };
    let got = admission.handle(
        ActionView::inline(&action),
        writer,
        &ctx,
        |_, _| panic!("unexpected market lookup"),
        |_| (),
    );
    let expected = if enabled {
        Ok(HandlerResult::Success)
    } else {
        Err(DispatchError::Rejected(0x92))
    };
    assert_eq!(got, expected);
}

#[test]
fn modified_user_row_selects_pool_and_retains_original_flag() {
    let user: Address = std::array::from_fn(|i| 0x11 + i as u8);
    let mut other = user;
    other[19] ^= 1;
    let keys = [user, other];
    let mut pools = PendingPools::default();
    pools
        .small
        .insert(user, vec![(time(2), transaction(&[2, 1, 8, 100, 101]))]);
    pools
        .big
        .insert(user, vec![(time(2), transaction(&[2, 2, 8, 100, 101]))]);
    let incoming = transaction(&[2, 1, 8, 110, 110]);
    let mut state = TradingState::default();
    let mut last_copy = "";
    let mut count = 0;
    for line in LINKS.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        if f[0] != last_copy {
            state = TradingState::default();
            last_copy = f[0];
        }
        // Each write is followed by two reads, one per sender.
        if f[4] == "0" {
            modify(
                &mut state,
                keys[f[1].parse::<usize>().unwrap()],
                f[2] == "1",
                f[3].parse().unwrap(),
            );
        }
        let sender = keys[f[4].parse::<usize>().unwrap()];
        let stored = (f[5] != "-").then(|| f[5].parse().unwrap());
        assert_eq!(state.evm_users.get(&sender).copied(), stored, "{line}");
        let forwarded = f[8].parse().unwrap();
        assert_eq!(
            f[6],
            if forwarded == 0 { "0x2240" } else { "0x25f0" },
            "{line}"
        );
        assert_eq!(
            state.check_pending_evm(&pools, sender, time(3), &incoming),
            result(f[7], forwarded),
            "{line}"
        );
        assert_eq!(
            state.check_pending_evm(&PendingPools::default(), sender, time(3), &incoming),
            Ok(forwarded),
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 54);
}
