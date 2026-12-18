// Independently authored #115 action-90 entry root.
// The admission macro, key-selection helpers, types, and opaque handler are
// supplied by the pinned MIT RE-010-node115-account-wrappers harness.
#[inline(never)]
pub fn e2b_deploy(ex: &mut Exchange, user: &User, act: &[u64; 29]) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<true>()) {
            Ok(set) => set,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    outcome_deploy(act, *user, ex)
}

#[cfg(test)]
mod central_outcome_deploy_tests {
    use super::*;

    fn exchange() -> Exchange {
        Exchange {
            _pad0: [0; 0xb78],
            prior_keys: BTreeSet::new(),
            gap: [0; 10],
            mode: 0,
            _pad1: [0; 0x3ca0 - 0xb9b],
            alias_table: IndexMap::with_hasher(SipState::default()),
        }
    }

    #[test]
    fn empty_admission_state_reaches_handler_result() {
        let mut ex = exchange();
        let user = User([0x11; 20]);
        let action = [0x22; 29];
        assert!(matches!(
            e2b_deploy(&mut ex, &user, &action),
            ActionResultWrap::OkUnit
        ));
    }

    #[test]
    fn original_user_prior_key_is_a_boundary_error() {
        let mut ex = exchange();
        let user = User([0x33; 20]);
        ex.prior_keys.insert(user);
        let action = [0x44; 29];
        assert!(matches!(
            e2b_deploy(&mut ex, &user, &action),
            ActionResultWrap::Err(ActionError::PriorKey)
        ));
    }

    #[test]
    fn effective_user_prior_key_is_a_boundary_error() {
        let mut ex = exchange();
        let original = User([0x55; 20]);
        let effective = User([0x66; 20]);
        ex.alias_table.insert(original, effective);
        ex.prior_keys.insert(effective);
        let action = [0x77; 29];
        assert!(matches!(
            e2b_deploy(&mut ex, &original, &action),
            ActionResultWrap::Err(ActionError::PriorKey)
        ));
    }
}
