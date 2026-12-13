use exchange::clock::ExchangeTime;
use exchange::outcome::{OutcomeDeployerRecord, OutcomeDeployers};
use exchange::stake_requirement::{
    check_stake_requirement, Chain, Hip3DexStakeEntry, Hip3StakeStateTag, SpotQuoteTokenStakeEntry,
    StakeCheckOutcome, StakeRequirement, UserStakeSnapshot,
};

pub fn run(chain: usize, mut words: impl Iterator<Item = u64>) {
    let mut read = || words.next().unwrap();
    let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][chain];
    let extra = StakeRequirement::ALL.get(read() as usize).copied();
    let member = read() != 0;
    let eligible = read() != 0;
    let timed = read() != 0;
    let state_tag = [
        Hip3StakeStateTag::Active0,
        Hip3StakeStateTag::DisabledPendingCooldown,
        Hip3StakeStateTag::Active2,
        Hip3StakeStateTag::Disabled,
    ][read() as usize];
    let is_hip3 = read() != 0;
    let same = read() != 0;
    let flag = read();
    let mut clock = || {
        ExchangeTime::from_words(std::array::from_fn(|_| u32::try_from(read()).unwrap())).unwrap()
    };
    let disabled = clock();
    let now_secs = clock();
    let user = [1; 20];
    let mut deployer = user;
    if !same {
        deployer[19] = 2;
    }
    let account_disallowed_for_deploy = read() != 0;
    let account_and_sub_account_values = vec![read(), read()];
    let active = read();
    let mut registry = OutcomeDeployers::Small(Default::default());
    let mut record = OutcomeDeployerRecord([0; 0x50]);
    record.0[0x4c] = u8::from(eligible);
    registry.insert(user, record);
    let snapshot = UserStakeSnapshot {
        user,
        now_secs,
        account_disallowed_for_deploy,
        account_and_sub_account_values,
        perp_dexs: vec![Hip3DexStakeEntry {
            is_hip3,
            deployer,
            state_tag,
            disabled_at_secs: Some(disabled),
        }],
        spot_quote_tokens: vec![SpotQuoteTokenStakeEntry {
            is_disabled: flag != 0,
            disabled_at_secs: timed.then_some(disabled),
        }],
        in_special_user_set: member,
        is_active_outcome_deployer: false,
        active_stake: (read() != 0).then_some(active),
    }
    .with_outcome_deployers(&registry);
    assert!(words.next().is_none());
    match check_stake_requirement(chain, &snapshot, extra) {
        StakeCheckOutcome::Ok {
            tag,
            total_required,
        }
        | StakeCheckOutcome::Rejected {
            tag,
            total_required: Some(total_required),
        } => println!("{tag} {total_required}"),
        StakeCheckOutcome::Rejected {
            tag,
            total_required: None,
        } => println!("{tag} -"),
    }
}
