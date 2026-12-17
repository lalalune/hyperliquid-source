use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::schema::{Hip3State, MigrationError, WireMode};
use node115_hip3_disabled_record::{Date, Time, Timestamp};

fn state(disabled_state: DisabledState, m: bool) -> Hip3State {
    let time = Timestamp {
        date: Date::new(2026, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    Hip3State {
        last_settlement_time: time,
        deploy_time: time,
        n_reserve_deployments_used: 42,
        disabled_state,
        m,
    }
}

fn bytes(state: &Hip3State, mode: WireMode) -> Vec<u8> {
    let mut out = Vec::new();
    state.encode_msgpack(mode, &mut out);
    out
}

#[test]
fn stable_row_migration_stages_m_and_restores_the_saved_byte_on_error() {
    for initial in [
        DisabledState::Na,
        DisabledState::UserDisabled,
        DisabledState::ValidatorDisabled,
        DisabledState::M,
    ] {
        for mode in [WireMode::Array, WireMode::Map] {
            let mut row = state(initial, false);
            let expected_stage = bytes(&state(DisabledState::M, false), mode);
            let mut visited = 0;
            let answer = row.run_quote_token_migration(|mut staged| {
                visited += 1;
                assert_eq!(bytes(staged.state(), mode), expected_stage);
                *staged.n_reserve_deployments_used_mut() += 3;
                Err::<(), _>(17)
            });
            assert_eq!(answer, Err(MigrationError::Operation(17)));
            assert_eq!(visited, 1);
            assert_eq!(row.disabled_state, initial);
            assert_eq!(row.n_reserve_deployments_used, 45);
            let result = row.run_quote_token_migration(|_| Ok::<_, ()>(91));
            assert_eq!(result, Ok(91));
            assert_eq!(row.disabled_state, DisabledState::M);
            assert!(!row.m);

            let mut marked = state(initial, true);
            let before = bytes(&marked, mode);
            let rejected = marked.run_quote_token_migration(|_| -> Result<(), ()> {
                panic!("downstream work reached for an already marked row")
            });
            assert_eq!(rejected, Err(MigrationError::Marked));
            assert_eq!(bytes(&marked, mode), before);
        }
    }
}
