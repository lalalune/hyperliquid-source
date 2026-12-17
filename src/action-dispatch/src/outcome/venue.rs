//! ActivateOutcomeDeployer. The absent string branch at 0x266823c
//! deactivates a venue, preserving the name and owner registration.
use super::{Owner, Venue, ZERO};
use crate::selection::{
    load, ActionView, Admission, DispatchError,
    DispatchError::{MissingTime, OutcomeMessage, OutcomeStatus, Rejected},
    HandlerContext, HandlerResult, SelectorState,
};
use action_wire::Address;
use node115_staking::StakeRequirementCategory;

fn validate_name(name: &str) -> Result<(), DispatchError> {
    // 0x446ab10 measures bytes first. The substring checks run before
    // scalar validation, even for names containing uppercase letters.
    if !(2..=4).contains(&name.len()) {
        return Err(OutcomeMessage(
            "venue name must be between 2 and 4 characters long",
        ));
    }
    const RESERVED: [&str; 14] = [
        "nyse", "cme", "hl", "hyp", "hkex", "lse", "krx", "sgx", "cboe", "ice", "usd", "eth",
        "btc", "sol",
    ];
    if RESERVED.iter().any(|part| name.contains(part)) {
        return Err(OutcomeMessage("venue name cannot use canonical name"));
    }
    if !name.bytes().all(|c| c.is_ascii_lowercase()) {
        return Err(OutcomeMessage(
            "venue name only accepts lower case characters",
        ));
    }
    Ok(())
}

impl Admission<'_> {
    fn check_venue_stake(
        &self,
        user: Address,
        context: &HandlerContext,
    ) -> Result<(), DispatchError> {
        if self
            .accounts
            .staking_links
            .get(&user)
            .is_some_and(|link| link.tag != 0)
        {
            return Err(Rejected(0x118));
        }
        let volume = |key| context.cancel_volumes.aggregate(key).scaled;
        let total = self
            .accounts
            .sub_accounts
            .children
            .get(&user)
            .into_iter()
            .flatten()
            .fold(volume(user), |sum, child| {
                sum.saturating_add(volume(child.address))
            });
        if total > 2_000_000_000 {
            return Err(Rejected(0x119));
        }
        let (_, required) = self.accounts.required_stake(
            user,
            context,
            Some(StakeRequirementCategory::Category3),
        )?;
        if self
            .accounts
            .stake_balances(user)
            .is_none_or(|(_, _, available)| available < required)
        {
            return Err(Rejected(0x11a));
        }
        Ok(())
    }

    pub(crate) fn activate_outcome_deployer<R>(
        &mut self,
        action: &ActionView<'_>,
        user: Address,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let name = if load(action.bytes, 8, 8)? == 1 << 63 {
            None
        } else {
            let name = action.text(8)?;
            validate_name(name)?;
            Some(name.as_bytes())
        };
        if self.selector.sends_disabled {
            return Err(Rejected(0x108));
        }
        if name.is_some() && user != ZERO {
            // This guard uses <2 at 0x2c5f42e, unlike the <3 transfer check.
            let class = context
                .transfer_classes
                .get(&user)
                .ok_or(DispatchError::InvalidReference(0x3c))?;
            let allowed = match *class {
                0 | 1 => true,
                4 => context.flag_7b8,
                _ => context.flag_7b9,
            };
            if !allowed {
                return Err(Rejected(0x180));
            }
        }
        let state = &self.accounts.outcomes;
        if state.paused {
            return Err(OutcomeStatus(7));
        }
        let Some(name) = name else {
            let venue = self
                .accounts
                .outcomes
                .venues
                .get_mut(&user)
                .ok_or(OutcomeMessage("not an outcome deployer"))?;
            if !venue.active {
                return Err(OutcomeMessage("not an active outcome deployer"));
            }
            let (day, second, nanos) = venue.activated.ok_or(MissingTime)?.parts();
            // 0xf14280 seconds. No representable clock can pass a deadline
            // beyond the end of the native calendar.
            if context.now.ok_or(MissingTime)?.parts() <= (day + 183, second, nanos) {
                return Err(OutcomeMessage("min staking duration not met"));
            }
            if self
                .accounts
                .outcomes
                .outcomes
                .values()
                .any(|row| row.owner == Owner::Deployed(user))
            {
                return Err(OutcomeMessage("deployer has active outcomes"));
            }
            venue.active = false;
            return Ok(HandlerResult::Success);
        };

        if !state.deployment_enabled {
            return Err(OutcomeMessage("deployment disabled"));
        }
        if user == ZERO {
            return Err(OutcomeMessage("invalid outcome deployer"));
        }
        if state.venues.contains_key(&user) {
            return Err(OutcomeMessage("already activated"));
        }
        if state.venues.len() >= state.venue_limit {
            return Err(OutcomeMessage("invalid deployer"));
        }
        if name == b"spot"
            || SelectorState::dex(self.state, name).is_ok()
            || state.venues.values().any(|row| row.name == name)
            || state.other_names.contains(name)
        {
            return Err(OutcomeMessage("duplicate venue name"));
        }
        self.check_venue_stake(user, context)?;
        let activated = Some(context.now.ok_or(MissingTime)?);
        self.accounts.outcomes.venues.insert(
            user,
            Venue {
                name: name.to_vec(),
                active: true,
                activated,
                sub_deployers: Default::default(),
            },
        );
        Ok(HandlerResult::Success)
    }
}
