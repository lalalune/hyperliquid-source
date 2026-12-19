//! Replays RE-008-i3928-lifecycle-body-emulation/vectors.tsv: the node #115 validator lifecycle
//! body 0x3c3d480 interpreted on its own bytes (change-profile, unregister and register arms,
//! with the profile wrapper, signer guard, cooldown deadline, jail_validator and the retirement
//! writer all on target bytes) against `ValidatorLifecycleState`.

use std::collections::{BTreeMap, VecDeque};

use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::{
    Address, JailingTime, RegisteredValidator, StakingChain, ValidatorLifecycleState,
    ValidatorProfileInput, ValidatorProfilePatch,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-lifecycle-body-emulation/vectors.tsv");
const SUCCESS: u16 = 0x1a2;

fn key(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn time(s: &str) -> JailingTime {
    let v: Vec<u32> = s.split('.').map(|x| x.parse().unwrap()).collect();
    JailingTime::new(v[0] as i32, v[1], v[2])
}

fn ip(s: &str) -> [u8; 4] {
    let v: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
    [v[0], v[1], v[2], v[3]]
}

fn text(s: &str) -> String {
    if s == "~" {
        return String::new();
    }
    match s.split_once('*') {
        Some((c, n)) => c.repeat(n.parse().unwrap()),
        None => s.to_string(),
    }
}

fn enc(s: &str) -> String {
    let first = s.chars().next();
    if s.is_empty() {
        "~".into()
    } else if s.len() > 8 && s.chars().all(|c| Some(c) == first) {
        format!("{}*{}", first.unwrap(), s.len())
    } else {
        s.into()
    }
}

fn tfmt(t: &JailingTime) -> String {
    format!("{}.{}.{}", t.major, t.seconds, t.nanos)
}

fn list(s: &str) -> Vec<&str> {
    if s == "-" { Vec::new() } else { s.split('+').collect() }
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').map(|kv| kv.split_once('=').unwrap()).collect()
}

fn join(items: Vec<String>) -> String {
    if items.is_empty() { "-".into() } else { items.join("+") }
}

struct Case {
    state: ValidatorLifecycleState,
    history: StakeHistory<StakeRow>,
    owner: Address,
    now: JailingTime,
    skip: bool,
}

fn build(f: &BTreeMap<&str, &str>) -> Case {
    let mut state = ValidatorLifecycleState { permissionless: true, ..Default::default() };
    state.set_profile_cooldowns(f["local"].parse().unwrap(), f["global"].parse().unwrap());
    state.last_global_signer_or_ip_change = time(f["lsc"]);
    for v in list(f["vals"]) {
        let p: Vec<&str> = v.split(':').collect();
        let owner = key(p[0]);
        state.validators.insert(
            owner,
            RegisteredValidator {
                profile: ValidatorProfileInput {
                    signer: key(p[1]),
                    node_ip: ip(p[2]),
                    commission_bps: p[3].parse().unwrap(),
                    disable_delegations: p[4] == "1",
                    name: text(p[5]),
                    description: text(p[6]),
                },
                registered_at: time(p[7]),
                last_signer_or_ip_change: time(p[8]),
                total_delegated: p[9].parse().unwrap(),
            },
        );
        if p[10] == "0" {
            state.missing_time_rows.insert(owner);
        }
    }
    for r in list(f["retired"]) {
        let p: Vec<&str> = r.split(':').collect();
        let signer = key(p[0]);
        state.retired_signers.insert(signer);
        state.retired_signer_rounds.insert(signer, p[1].parse().unwrap());
        state.retired_signer_owners.insert(signer, key(p[2]));
    }
    for k in list(f["jailed"]) {
        state.jailed_signers.insert(key(k));
    }
    for u in list(f["until"]) {
        let (k, t) = u.split_once('@').unwrap();
        state.jailed_until.insert(key(k), time(t));
    }
    for k in list(f["exempt"]) {
        state.private_ip_exempt.insert(key(k));
        state.protected_validators.insert(key(k));
    }
    let rows: VecDeque<(u64, StakeRow)> =
        list(f["rounds"]).into_iter().map(|r| (r.parse().unwrap(), StakeRow::default())).collect();
    Case {
        state,
        history: StakeHistory { anchor: 0, rows: HistoryRows::Ring(rows) },
        owner: key(f["owner"]),
        now: time(f["now"]),
        skip: f["skip"] == "1",
    }
}

fn patch(s: &str) -> ValidatorProfilePatch {
    let mut p = ValidatorProfilePatch::default();
    if s == "-" {
        return p;
    }
    for item in s.split(',') {
        let (k, v) = item.split_once(':').unwrap();
        match k {
            "name" => p.name = Some(text(v)),
            "desc" => p.description = Some(text(v)),
            "comm" => p.commission_bps = Some(v.parse().unwrap()),
            "dis" => p.disable_delegations = Some(v == "1"),
            "ip" => p.node_ip = Some(ip(v)),
            "signer" => p.signer = Some(key(v)),
            _ => panic!("patch field {k}"),
        }
    }
    p
}

fn profile(s: &str) -> ValidatorProfileInput {
    let p: Vec<&str> = s.split(':').collect();
    ValidatorProfileInput {
        signer: key(p[0]),
        node_ip: ip(p[1]),
        commission_bps: p[2].parse().unwrap(),
        disable_delegations: p[3] == "1",
        name: text(p[4]),
        description: text(p[5]),
    }
}

fn post(s: &ValidatorLifecycleState) -> String {
    let vals = s
        .validators
        .iter()
        .map(|(o, v)| {
            let p = &v.profile;
            format!(
                "{:02x}:{:02x}:{}:{}:{}:{}:{}",
                o[0],
                p.signer[0],
                p.node_ip.map(|b| b.to_string()).join("."),
                p.commission_bps,
                p.disable_delegations as u8,
                enc(&p.name),
                enc(&p.description)
            )
        })
        .collect();
    let active = s.validators.keys().map(|o| format!("{:02x}", o[0])).collect();
    let times = s
        .validators
        .iter()
        .filter(|(o, _)| !s.missing_time_rows.contains(*o))
        .map(|(o, v)| {
            format!("{:02x}@{}@{}", o[0], tfmt(&v.registered_at), tfmt(&v.last_signer_or_ip_change))
        })
        .collect();
    let jailed = s.jailed_signers.iter().map(|k| format!("{:02x}", k[0])).collect();
    let until = s.jailed_until.iter().map(|(k, t)| format!("{:02x}@{}", k[0], tfmt(t))).collect();
    let retired = s
        .retired_signers
        .iter()
        .map(|k| {
            let round = s.retired_signer_rounds.get(k).map_or("?".into(), u64::to_string);
            let owner = s.retired_signer_owners.get(k).map_or("??".into(), |o| format!("{:02x}", o[0]));
            format!("{:02x}:{}:{}", k[0], round, owner)
        })
        .collect();
    [
        format!("vals={}", join(vals)),
        format!("active={}", join(active)),
        format!("times={}", join(times)),
        format!("lsc={}", tfmt(&s.last_global_signer_or_ip_change)),
        format!("jailed={}", join(jailed)),
        format!("until={}", join(until)),
        format!("retired={}", join(retired)),
    ]
    .join(";")
}

#[test]
fn lifecycle_body_vectors_match_the_model() {
    let mut counts = BTreeMap::new();
    for line in VECTORS.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        let (arm, name, inputs, status, want) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        let f = fields(inputs);
        let mut c = build(&f);
        let result = match arm {
            "change" => c.state.patch_profile_with_history(
                c.now,
                c.owner,
                patch(f["patch"]),
                c.skip,
                Some(&c.history),
            ),
            "unregister" => c.state.unregister_validator_with_history(c.owner, Some(&c.history)),
            "register" => c.state.register_validator_with_jail_flag(
                StakingChain::Testnet,
                c.now,
                c.owner,
                profile(f["profile"]),
                0,
                0,
                c.skip,
            ),
            _ => panic!("arm {arm}"),
        };
        let tag = result.map_or_else(|e| e.native_tag(), |()| SUCCESS);
        assert_eq!(format!("{tag:#x}"), status, "{arm} {name}: status");
        assert_eq!(post(&c.state), want, "{arm} {name}: post state");
        *counts.entry(arm).or_insert(0) += 1;
    }
    assert_eq!(counts.get("change"), Some(&59));
    assert_eq!(counts.get("unregister"), Some(&13));
    assert_eq!(counts.get("register"), Some(&15));
}
