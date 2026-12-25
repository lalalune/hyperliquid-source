//! What a decided `validatorL1Vote` changes of a DEX (`0x2913750`). Validators
//! need no authority here, no stake is asked for, and the time of the last
//! settlement does not delay a halt (`RE-010-node115-l1-vote-apply`).

use super::*;

impl Market {
    /// `0x2bee760`. The market has no positions here that it would settle.
    fn halt(slot: &mut PerpDexSlot<Self>, id: u64, now: ExchangeTime) {
        if slot.clearinghouse.halted_mut().insert(id)
            && let DexMetadata::Hip3 { state, .. } = &mut slot.metadata
        {
            state.last_settlement_time = now.into();
        }
    }
}

impl Deployment {
    /// `D`. A market of the main DEX is left to the caller, which gets its index.
    pub(crate) fn halt_by_vote(
        &mut self,
        coin: &str,
        perps: &PerpLedger,
        now: ExchangeTime,
    ) -> Result<Result<Option<u32>, u16>, String> {
        let (pdi, index) = match self.find_coin(coin, perps) {
            Ok(found) => found,
            Err(tag) => return Ok(Err(tag)),
        };
        if pdi.is_main() {
            return Ok(Ok(Some(index as u32)));
        }
        let slot = self.registry.get_mut(pdi).map_err(|e| format!("{e:?}"))?;
        let id = slot.asset_entries[index].word_110;
        Market::halt(slot, id, now);
        Ok(Ok(None))
    }

    /// `P`. Nothing resumes when the DEX is enabled again.
    pub(crate) fn disable_by_vote(
        &mut self,
        name: &str,
        disabled: bool,
        now: ExchangeTime,
    ) -> Result<Result<(), u16>, String> {
        let count = |market: &Market| market.house.metadata.assets.records.len() as u64;
        let result = self.registry.apply_validator_disabled(name, disabled, count, |registry, id| {
            let slot = registry.get_mut(Pdi(id as usize / 10_000)).expect("the DEX of the vote");
            Market::halt(slot, id, now);
        });
        match result {
            Ok(()) => Ok(Ok(())),
            Err(RegistryError::DexNameTooLong) => Ok(Err(TAG_COIN_TOO_LONG)),
            Err(RegistryError::DexRegistrationMismatch) => Ok(Err(TAG_UNKNOWN_DEX)),
            Err(error) => Err(format!("{error:?}")),
        }
    }

    /// `G`: `lift` takes the block of the growth mode away again.
    pub(crate) fn fee_mode_by_vote(
        &mut self,
        coin: &str,
        lift: bool,
        perps: &PerpLedger,
    ) -> Result<Result<(), u16>, String> {
        let (pdi, index) = match self.find_coin(coin, perps) {
            Ok(found) => found,
            Err(tag) => return Ok(Err(tag)),
        };
        if pdi.is_main() {
            return Ok(Err(TAG_UNKNOWN_DEX));
        }
        match self.registry.block_growth_mode(pdi, index, lift) {
            Ok(()) => Ok(Ok(())),
            Err(error) => error.tag().map(Err).ok_or_else(|| format!("{error:?}")),
        }
    }
}
