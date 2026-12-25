//! `setOracle` (raw 2, `0x2c48da7`) on a DEX of this engine, which has no
//! users and no orders, and the daily roll of its prices. The price rules are
//! `action_dispatch::deployer_oracle` (`RE-007-i3920-set-oracle`).

use action_dispatch::deployer_oracle::{self, Dex, MIN_INTERVAL_MS, Submitted};
use clearinghouse::oracle_write::{self, PriceRow, PriceSlot};
use dex_registry::registry::oracle::OracleLane;

use super::*;

const DAY_MS: u64 = 86_400_000;

fn price_rows(house: &House) -> Vec<PriceRow> {
    let slot = |lane: &OracleLane| PriceSlot {
        px: lane.values[0],
        daily_px: lane.values[1],
        time: words(&lane.stamp),
    };
    house
        .oracle
        .iter()
        .map(|lanes| lanes.each_ref().map(slot))
        .collect()
}

fn store(house: &mut House, rows: &[PriceRow]) {
    for (lanes, row) in house.oracle.iter_mut().zip(rows) {
        for (lane, slot) in lanes.iter_mut().zip(row) {
            lane.values = [slot.px, slot.daily_px];
            for (bytes, word) in lane.stamp.chunks_exact_mut(4).zip(slot.time) {
                bytes.copy_from_slice(&word.to_le_bytes());
            }
        }
    }
}

pub(super) fn words(stamp: &[u8; 12]) -> [u32; 3] {
    let words = stamp.as_chunks::<4>().0;
    std::array::from_fn(|i| u32::from_le_bytes(words[i]))
}

impl Deployment {
    /// The counts are checked before the authority, every coin after it.
    pub(super) fn set_oracle(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        name: &str,
        submitted: &Submitted,
    ) -> Result<(), Failure> {
        let pdi = self
            .registry
            .pdi_by_name(name)
            .ok_or(Failure::Tag(TAG_UNKNOWN_DEX))?;
        if !submitted.counts_allowed() {
            return Err(Failure::Tag(TAG_COIN_TOO_LONG));
        }
        self.registry
            .authorize_hip3_action(pdi, Hip3DeployAction::SetOracle, &signer)?;
        for coin in submitted.coins() {
            if self.coin(coin, block).map_err(Failure::Tag)?.0 != pdi {
                return Err(Failure::Tag(0xf8));
            }
        }
        let row = self.registry.get_mut(pdi)?;
        let DexMetadata::Hip3 {
            limits, ss: None, ..
        } = &row.metadata
        else {
            return Err(Failure::Tag(0x156));
        };
        let market = &mut row.clearinghouse;
        let halted = market.halted();
        let records = &market.house.metadata.assets.records;
        let markets: Vec<_> = records
            .iter()
            .zip(&row.asset_entries)
            .map(|(record, entry)| deployer_oracle::Market {
                name: &record.name,
                size_decimals: record.decimals,
                last_trade: entry.word_108,
                halted: halted.contains(&entry.word_110),
            })
            .collect();
        let dex = Dex {
            index: pdi.0 as u64,
            daily_px_range: limits.daily_px_range.get(),
            markets: &markets,
        };
        let next = market
            .oracle_time
            .deadline(Duration::from_millis(MIN_INTERVAL_MS));
        let mut rows = price_rows(&market.house);
        // The warnings are part of the target's reply to the action. The
        // results of this engine have no place for them.
        let _warnings = deployer_oracle::set_oracle(
            &dex,
            &mut rows,
            submitted,
            block.now.words(),
            block.now < next,
        )
        .map_err(|refusal| Failure::Tag(refusal.tag()))?;
        store(&mut market.house, &rows);
        market.oracle_time = block.now;
        Ok(())
    }

    /// `0x2be254c` in the begin-block work: the first one of a new UTC day
    /// makes the prices of that time the daily prices.
    pub(crate) fn roll_daily_prices(&mut self, previous_ms: u64, now_ms: u64) {
        let day = |ms: u64| i32::try_from(ms / DAY_MS).unwrap_or(i32::MAX);
        for pdi in 1..self.registry.len() {
            let house = &mut self
                .registry
                .get_mut(Pdi(pdi))
                .expect("a row")
                .clearinghouse
                .house;
            let mut rows = [price_rows(house)];
            if !oracle_write::roll_daily(day(previous_ms), day(now_ms), &mut rows) {
                return;
            }
            store(house, &rows[0]);
        }
    }
}
