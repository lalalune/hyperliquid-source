use serde::Deserialize;

#[derive(Deserialize, Debug, PartialEq)]
pub enum EventType {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;

    #[test]
    fn both_event_forms_in_visitor_order() {
        for (index, name) in [
            "Deposit",
            "InvalidatedWithdrawal",
            "RequestedWithdrawal",
            "FinalizedWithdrawal",
            "FinalizedValidatorSetUpdate",
            "RequestedValidatorSetUpdateEvent",
        ]
        .iter()
        .enumerate()
        {
            for input in [format!(" \"{name}\""), format!("{{ \"{name}\" : null\n}}")] {
                assert_eq!(from_str::<EventType>(&input).unwrap() as usize, index);
            }
        }
    }

    #[test]
    fn unknown_variant_non_unit_and_bad_terminators() {
        for input in [
            "",
            "0",
            "{}",
            "\"RequestedValidatorSetUpdate\"",
            "{\"Deposit\":1}",
            "{\"Deposit\":null",
            "{\"Deposit\":null,\"RequestedWithdrawal\":null}",
        ] {
            assert!(from_str::<EventType>(input).is_err(), "{input}");
        }
    }
}
