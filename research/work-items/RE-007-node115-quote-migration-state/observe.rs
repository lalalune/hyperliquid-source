// Emit the actual registry serializer output before, during and after the operation.
use dex_registry::date_time_display::{Date, Time};
use dex_registry::disabled_record::Timestamp;
use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::schema::{Hip3State, MigrationError, WireMode};

fn encoded(state: &Hip3State, mode: WireMode) -> String {
    let mut bytes = Vec::new();
    state.encode_msgpack(mode, &mut bytes);
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}

fn main() {
    let ts = Timestamp {
        date: Date::new(2026, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    for (tag, disabled_state) in [
        DisabledState::Na,
        DisabledState::UserDisabled,
        DisabledState::ValidatorDisabled,
        DisabledState::M,
    ]
    .into_iter()
    .enumerate()
    {
        for m in [false, true] {
            for mode in [WireMode::Array, WireMode::Map] {
                for success in [false, true] {
                    let mut s = Hip3State {
                        last_settlement_time: ts,
                        deploy_time: ts,
                        n_reserve_deployments_used: 42,
                        disabled_state,
                        m,
                    };
                    let before = encoded(&s, mode);
                    let mut during = "-".to_string();
                    let outcome = s.run_quote_token_migration(|mut staged| {
                        during = encoded(staged.state(), mode);
                        *staged.n_reserve_deployments_used_mut() = 43;
                        if success {
                            Ok(())
                        } else {
                            Err(719)
                        }
                    });
                    let result = match outcome {
                        Ok(()) => "success",
                        Err(MigrationError::Marked) => "marked",
                        Err(MigrationError::Operation(719)) => "upstream",
                        _ => unreachable!(),
                    };
                    println!(
                        "{tag} {} {mode:?} {} {result} {before} {during} {}",
                        u8::from(m),
                        u8::from(success),
                        encoded(&s, mode)
                    );
                }
            }
        }
    }
}
