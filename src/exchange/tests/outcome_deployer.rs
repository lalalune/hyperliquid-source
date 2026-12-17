use exchange::outcome::{
    check_outcome_deployer, DeployerError, OutcomeDeployerRecord, OutcomeDeployers,
};
use exchange::stake_requirement::{count_requirement_units, StakeRequirement, UserStakeSnapshot};

#[test]
fn membership_and_active_status_are_distinct() {
    let user = [0x34; 20];
    let mut other = user;
    other[19] += 1;
    let mut value = OutcomeDeployerRecord([0xff; 0x50]);
    value.0[0x4c] = 0;
    let mut map = OutcomeDeployers::Small(Default::default());
    assert_eq!(
        check_outcome_deployer(&user, &map),
        Err(DeployerError::Missing)
    );
    map.insert(user, value);
    map.insert(other, OutcomeDeployerRecord([1; 0x50]));
    assert_eq!(
        check_outcome_deployer(&user, &map),
        Err(DeployerError::Inactive)
    );
    assert_eq!(check_outcome_deployer(&other, &map), Ok(other));
    assert_eq!(DeployerError::TAG, 0x191);
    assert_eq!(DeployerError::Missing.message(), "not an outcome deployer");
    assert_eq!(
        DeployerError::Inactive.message(),
        "not an active outcome deployer"
    );
}

#[test]
fn stake_units_follow_the_current_registry_on_each_lookup() {
    let user = [7; 20];
    let mut record = OutcomeDeployerRecord([0; 0x50]);
    let mut map = OutcomeDeployers::Large(Default::default());
    let mut snapshot = UserStakeSnapshot::<u64> {
        user,
        ..Default::default()
    };
    for (flag, expected) in [(1, 1), (0, 0), (255, 1), (0, 0)] {
        record.0[0x4c] = flag;
        map.insert(user, record);
        snapshot = snapshot.with_outcome_deployers(&map);
        for additional in [false, true] {
            assert_eq!(
                count_requirement_units(StakeRequirement::OutcomeDeployer, &snapshot, additional),
                expected
            );
        }
    }
}
