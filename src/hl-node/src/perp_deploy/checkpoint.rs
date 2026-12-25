//! Canonical extension of the local ledger, not the native outer state file.
//! Persist each HIP-3 row using the named #115 format. The empty books, margin
//! seed and per-PDI IDs are derived only for markets made by this registration
//! path. No trades are accepted.

use super::*;
use crate::ledgers::{put, take};
use crate::spot_deploy::TokenRecords;
use dex_registry::registry::{
    PerpAssetEntry,
    deployer_fees::{deployer_fees, fee_scale_allowed},
    oracle::OracleLane,
};
use exchange::annotation::Annotation;
use dex_registry::reload::decode_exact;

/// Price, daily price and time of an oracle lane.
type Lane = (u64, u64, [u8; 12]);
/// The last trade and the three lanes.
type Price = (u64, [Lane; 3]);
type Asset = ((Vec<u8>, u32), (u8, u8, bool), Price);
/// The bits of each funding value, in the order of the native map.
type FundingRow = [Vec<(u64, u64)>; 3];
/// Description and tiers of each table after the seed, in the order of the
/// IDs. Deductions and IDs follow from them.
type TableRow = (String, Vec<(u64, u8)>);
/// Asset, category, description, display name, keywords and time.
type AnnotationText = ((String, String), (Option<String>, Vec<String>));
type AnnotationRow = (u64, AnnotationText, [u32; 3]);
type Settings = ((FundingRow, [u8; 12]), Vec<TableRow>, Vec<AnnotationRow>);
type SlotRow = (Vec<u8>, u64, (Vec<Asset>, Settings));
/// First byte of the section. Older nodes wrote 1 or 2 also with rows. Rows of
/// form 1 lack funding values, margin tables or annotations, and their forms
/// cannot be told apart. Rows of form 2 lack oracle lanes, and their new
/// assets were not halted.
const ABSENT: u8 = 0;
const NO_ROWS: u8 = 1;
const OLD_ROWS: u8 = 2;
const ROWS: u8 = 3;
type AuctionRow = (u32, [u64; 2], [u64; 4]);

/// Category, description, display name, keywords and time of a token annotation.
type TokenAnnotationRow = ((String, String), (Option<String>, Vec<String>), [u32; 3]);

impl TokenRecords {
    fn write(&self, out: &mut Vec<u8>) {
        let annotations = self.annotations.iter().map(|(&token, a)| {
            let texts = (a.category.clone(), a.description.clone());
            (token, (texts, (a.display_name.clone(), a.keywords.clone()), a.updated_at.words()))
        });
        put(out, annotations.collect::<BTreeMap<usize, TokenAnnotationRow>>());
        put(out, &self.evm_contracts);
        let requests = self.evm_requests.iter().map(|(&token, &(address, extra))| (token, (address, extra as u8)));
        put(out, requests.collect::<BTreeMap<_, _>>());
        put(out, (&self.deployer_labels, self.evm_requests_open));
    }

    fn read(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        for (token, ((category, description), (display_name, keywords), words)) in
            take::<BTreeMap<usize, TokenAnnotationRow>>(input)?
        {
            let updated_at = ExchangeTime::from_words(words).ok_or("invalid token annotation time")?;
            let row = Annotation { category, description, display_name, keywords, updated_at };
            out.annotations.insert(token, row);
        }
        out.evm_contracts = take(input)?;
        for (token, (address, extra)) in take::<BTreeMap<usize, (Address, u8)>>(input)? {
            out.evm_requests.insert(token, (address, extra as i8));
        }
        (out.deployer_labels, out.evm_requests_open) = take(input)?;
        Ok(out)
    }
}

impl DeployInputs {
    fn write(&self, out: &mut Vec<u8>) {
        let l = self.limits;
        put(
            out,
            [
                l.total_oi_cap2,
                l.oi_sz_cap_per_perp,
                l.max_transfer_ntl2,
                l.max_under_initial_margin_transfer_ntl2,
                l.daily_px_range.get(),
                l.max_n_users_with_positions,
            ],
        );
        put(
            out,
            self.auction.map(|a| {
                (
                    a.context.tag,
                    [a.context.price, a.context.token],
                    [a.bucket_millis, a.bucket_id, a.start_price, a.floor],
                )
            }),
        );
        put(
            out,
            (
                self.require_isolated,
                self.class_4_open,
                self.other_classes_open,
            ),
        );
        put(out, &self.classes);
        put(out, &self.deployment_classes);
        put(out, (&self.aqav2_roles, &self.active_outcome_deployers));
        put(out, (&self.names_68, &self.names_38));
    }

    fn read(input: &mut &[u8]) -> Result<Self, String> {
        let [
            total_oi_cap2,
            oi_sz_cap_per_perp,
            max_transfer_ntl2,
            max_under_initial_margin_transfer_ntl2,
            range,
            max_n_users_with_positions,
        ] = take(input)?;
        let limits = Hip3Limits {
            total_oi_cap2,
            oi_sz_cap_per_perp,
            max_transfer_ntl2,
            max_under_initial_margin_transfer_ntl2,
            daily_px_range: std::num::NonZeroU64::new(range).ok_or("zero daily_px_range")?,
            max_n_users_with_positions,
        };
        let auction = take::<Option<AuctionRow>>(input)?.map(
            |(tag, [price, token], [bucket_millis, bucket_id, start_price, floor])| Auction {
                context: RegistrationContext { tag, price, token },
                bucket_millis,
                bucket_id,
                start_price,
                floor,
            },
        );
        let (require_isolated, class_4_open, other_classes_open) = take(input)?;
        let classes = take(input)?;
        let deployment_classes = take(input)?;
        let (aqav2_roles, active_outcome_deployers) = take(input)?;
        let (names_68, names_38) = take(input)?;
        Ok(Self {
            limits,
            auction,
            require_isolated,
            class_4_open,
            other_classes_open,
            classes,
            deployment_classes,
            aqav2_roles,
            active_outcome_deployers,
            names_68,
            names_38,
        })
    }
}

fn slot_row(slot: &PerpDexSlot<Market>) -> SlotRow {
    let mut metadata = Vec::new();
    slot.metadata.encode_msgpack(WireMode::Map, &mut metadata);
    let market = &slot.clearinghouse;
    let assets = market
        .house
        .metadata
        .assets
        .records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let entry = &slot.asset_entries[index];
            let halted = market.halted().contains(&entry.word_110);
            (
                (record.name.clone(), record.key),
                (record.flag, record.decimals, halted),
                (
                    entry.word_108,
                    market.house.oracle[index].map(|l| (l.values[0], l.values[1], l.stamp)),
                ),
            )
        })
        .collect();
    let funding = FundingSetting::ALL.map(|setting| {
        let entries = market.funding.entries(setting).iter();
        entries
            .map(|&(asset, value)| (asset, value.to_bits()))
            .collect()
    });
    let tables = margin_tables::rows(&market.house.metadata.tables);
    let tables = tables.into_iter().skip(1).map(|(_, table)| {
        let tiers = table.tiers().into_iter();
        (
            table.0.name.clone(),
            tiers.map(|t| (t.lower_bound, t.max_leverage.get())).collect(),
        )
    });
    let annotations = market.annotations.iter().map(|(&asset, a)| {
        let text = (
            (a.category.clone(), a.description.clone()),
            (a.display_name.clone(), a.keywords.clone()),
        );
        (asset, text, a.updated_at.words())
    });
    let settings =
        ((funding, super::stamp(market.oracle_time)), tables.collect(), annotations.collect());
    (metadata, market.collateral, (assets, settings))
}

impl Deployment {
    pub(crate) fn encode(state: Option<&Self>) -> Vec<u8> {
        let Some(state) = state else {
            return vec![ABSENT];
        };
        let created = state.registry.len() - 1;
        let mut out = vec![if created == 0 { NO_ROWS } else { ROWS }];
        state.inputs.write(&mut out);
        put(&mut out, state.spot_market.is_some());
        if let Some(market) = &state.spot_market {
            out.extend(market.encode());
        }
        put(&mut out, state.spot_tokens.is_some());
        if let Some(tokens) = &state.spot_tokens {
            out.extend(tokens.encode());
        }
        put(&mut out, created);
        for row in state.hip3_dexes() {
            put(&mut out, slot_row(row));
        }
        out
    }

    /// A section of the ledgers: the freeze sets and [`TokenRecords`] of the spot tokens. 0 without
    /// either, 1 with freeze sets only, 2 with the records behind them.
    pub(crate) fn encode_tokens(state: Option<&Self>) -> Vec<u8> {
        let market = state.and_then(|state| state.spot_market.as_ref());
        let Some(market) = market.filter(|market| !market.frozen.is_empty() || market.records.is_some()) else {
            return vec![0];
        };
        let mut out = vec![1 + u8::from(market.records.is_some())];
        put(&mut out, &market.frozen);
        if let Some(records) = &market.records {
            records.write(&mut out);
        }
        out
    }

    pub(crate) fn decode_tokens(
        state: Option<&mut Self>,
        input: &mut &[u8],
        spot: &SpotClearinghouse,
    ) -> Result<(), String> {
        let tag = take::<u8>(input)?;
        if tag == 0 {
            return Ok(());
        }
        let market = state.and_then(|state| state.spot_market.as_mut());
        let market = market.ok_or("token records without a spot market")?;
        market.frozen = take(input)?;
        market.records = match tag {
            1 => None,
            2 => Some(TokenRecords::read(input)?),
            _ => return Err("unknown form of the token records".into()),
        };
        market.check_rows(spot)
    }

    pub(crate) fn decode(
        input: &mut &[u8],
        chain: ChainName,
        main: &PerpLedger,
        spot: &SpotClearinghouse,
    ) -> Result<Option<Self>, String> {
        let form = take::<u8>(input)?;
        if form == ABSENT {
            return Ok(None);
        }
        if form > ROWS {
            return Err(format!("unknown form {form} of the HIP-3 deployment section"));
        }
        let inputs = DeployInputs::read(input)?;
        let market = take::<bool>(input)?
            .then(|| SpotMarketInputs::decode(input))
            .transpose()?;
        if let Some(market) = &market {
            market.check_rows(spot)?;
        }
        let mut out = Self::new(inputs, market);
        out.spot_tokens = take::<bool>(input)?
            .then(|| SpotTokenInputs::decode(input))
            .transpose()?;
        if let Some(tokens) = &out.spot_tokens
            && tokens
                .registrations
                .keys()
                .any(|&index| index >= spot.tokens.len())
        {
            return Err("spot registration missing a token".into());
        }
        let count = take::<usize>(input)?;
        if count >= 2000 {
            return Err("too many HIP-3 DEXes".into());
        }
        if [NO_ROWS, OLD_ROWS].contains(&form) && count > 0 {
            return Err(format!(
                "the checkpoint has {count} HIP-3 DEXes written by an older hl-node, without all \
                 their settings; replay the blocks from a state before the first DEX"
            ));
        }
        for _ in 0..count {
            let row = take::<SlotRow>(input)?;
            out.restore(row, chain, main, spot)?;
        }
        Ok(Some(out))
    }

    fn restore(
        &mut self,
        (bytes, collateral, (assets, ((funding_row, oracle_time), table_rows, annotation_rows))): SlotRow,
        chain: ChainName,
        main: &PerpLedger,
        spot: &SpotClearinghouse,
    ) -> Result<(), String> {
        let metadata = decode_exact(&bytes).map_err(|e| format!("DEX metadata: {e:?}"))?;
        let DexMetadata::Hip3 {
            schema, ss, state, ..
        } = &metadata
        else {
            return Err("Main in HIP-3 checkpoint".into());
        };
        if registry::check_dex_short_name(&schema.name) != registry::DexNameStatus::Accepted
            || schema.name == "spot"
            || !(1..=50).contains(&schema.full_name.len())
            || collateral >= spot.tokens.len() as u64
            || assets.is_empty()
            || (ss.is_some() && (chain == ChainName::Mainnet || collateral != 0))
        {
            return Err("inconsistent HIP-3 checkpoint".into());
        }
        // A new deployment scans for an existing owner unless that older
        // row is in the M state (0x446b170). The name index is checked first.
        if self.registry.pdi_by_name(&schema.name).is_some() {
            return Err(format!(
                "DEX index: {:?}",
                RegistryError::DuplicateDexName(schema.name.clone())
            ));
        }
        if self.hip3_dexes().any(|row| {
            matches!(
                &row.metadata,
                DexMetadata::Hip3 { schema: old, state: status, .. }
                    if old.deployer == schema.deployer && status.disabled_state != DisabledState::M
            )
        }) {
            return Err("duplicate HIP-3 deployer".into());
        }
        let pdi = Pdi(self.registry.len());
        let mut house = new_house(CreationInputs {
            perp_count: pdi.0,
            full_name: &schema.full_name,
            collateral,
            asset_count: spot.tokens.len() as u64,
            flag_4d: ss.is_some().into(),
            exchange_b9a: network(chain) as u8,
            supported_collateral: &[collateral],
        });
        for (description, tiers) in table_rows {
            let tier = |(lower_bound, leverage): (u64, u8)| {
                Some(RawMarginTier {
                    lower_bound,
                    max_leverage: leverage.try_into().ok()?,
                })
            };
            let margin_tiers: Option<Vec<_>> = tiers.into_iter().map(tier).collect();
            let table = RawMarginTable {
                description,
                margin_tiers: margin_tiers.ok_or("HIP-3 margin table without leverage")?,
            };
            margin_tables::insert(&mut house.metadata.tables, table, collateral)
                .map_err(|e| format!("HIP-3 margin table: {e}"))?;
        }
        let mut entries = Vec::new();
        let names = &mut self
            .registry
            .get_mut(Pdi::MAIN)
            .expect("has Main")
            .clearinghouse
            .house;
        if ss.is_some() && names.metadata.assets.records.is_empty() {
            index_main(names, main);
        }
        for ((name, key), (flag, decimals, is_halted), (value, lanes)) in assets {
            let rules = Admission {
                prefix: &schema.name,
                kind: network(chain) as u8,
                // +0x42ae limits registration and mode changes. An asset can
                // have normal margin from before it was set.
                require_flag: false,
            };
            let checked = house
                .check_asset(names, rules, &name, flag, 0)
                .map_err(|e| format!("DEX asset: {e:?}"))?;
            let records = &mut house.metadata.assets.records;
            if flag > 2
                || decimals > 6
                || (key >= 50 && !house.metadata.tables.contains(key))
                || !(1..=0x7fff_ffff_ffff_fffe).contains(&value)
                || records.iter().any(|r| r.name == name)
                || lanes.iter().any(|&(price, daily, stamp)| {
                    price == 0
                        || !(1..=0x7fff_ffff_ffff_fffe).contains(&daily)
                        || ExchangeTime::from_words(oracle_update::words(&stamp)).is_none()
                })
            {
                return Err("invalid DEX registration record".into());
            }
            let id = (pdi.0 * 10_000 + records.len()) as u64;
            records.push(AssetRecord {
                name,
                key,
                flag,
                decimals,
            });
            let lane = |(price, daily, stamp)| OracleLane { values: [price, daily], stamp };
            house.oracle.push(lanes.map(lane));
            if let Some(overrides) = &mut house.overrides {
                overrides.insert(id, checked[1]);
            }
            if is_halted {
                house.tracked.as_mut().expect("new HIP-3").insert(id);
            }
            entries.push(PerpAssetEntry {
                word_108: value,
                word_110: id,
                word_118: 0,
            });
        }
        // This local ledger can only acquire caps through 0x2c4efa0.
        // The key must name an asset of this row and the value must have
        // passed the unsigned bounds of the conversion.
        if schema.asset_to_oi_cap.iter().any(|(&asset, &cap)| {
            asset / 10_000 != pdi.0 as u64
                || asset % 10_000 >= entries.len() as u64
                || !(registry::OI_CAP_MIN..registry::OI_CAP_LIMIT).contains(&cap)
        }) {
            return Err("invalid HIP-3 open interest cap".into());
        }
        // Only a DEX without a Star state takes fees (0x2c42a0e).
        let fees = deployer_fees(&metadata).ok_or("undecodable HIP-3 fee states")?;
        if (ss.is_some() && !fees.is_empty())
            || fees.iter().any(|&(asset, fee)| {
                asset / 10_000 != pdi.0 as u64
                    || asset % 10_000 >= entries.len() as u64
                    || !fee_scale_allowed(fee.fs, fee.gm)
            })
        {
            return Err("invalid HIP-3 deployer fee".into());
        }
        let mut funding = FundingValues::default();
        for (setting, row) in FundingSetting::ALL.into_iter().zip(funding_row) {
            for (asset, bits) in row {
                let value = f64::from_bits(bits);
                let known = funding
                    .entries(setting)
                    .iter()
                    .any(|&(key, _)| key == asset);
                if asset / 10_000 != pdi.0 as u64
                    || asset % 10_000 >= entries.len() as u64
                    || known
                    || !setting.allows(value)
                {
                    return Err("invalid HIP-3 funding value".into());
                }
                funding.insert(setting, asset, value);
            }
        }
        let mut annotations = BTreeMap::new();
        for (asset, ((category, description), (display_name, keywords)), time) in annotation_rows {
            let action = PerpAnnotation {
                coin: "",
                category: &category,
                description: &description,
                display_name: display_name.as_deref(),
                keywords: keywords.iter().map(String::as_str).collect(),
            };
            let row = ExchangeTime::from_words(time)
                .and_then(|time| Annotation::new(&action, time).ok())
                .ok_or("invalid HIP-3 annotation")?;
            if asset / 10_000 != pdi.0 as u64
                || asset % 10_000 >= entries.len() as u64
                || annotations.insert(asset, row).is_some()
            {
                return Err("invalid HIP-3 annotation".into());
            }
        }
        let oracle_time = ExchangeTime::from_words(oracle_update::words(&oracle_time))
            .ok_or("invalid HIP-3 oracle time")?;
        if state.disabled_state == DisabledState::UserDisabled && house.tracked.as_ref().map(BTreeSet::len) != Some(entries.len()) {
            return Err("user-disabled DEX has a live asset".into());
        }
        let market = Market {
            house,
            oracle_time,
            collateral,
            funding,
            annotations,
        };
        self.registry
            .register_hip3(metadata, market)
            .map_err(|e| format!("DEX index: {e:?}"))?;
        self.registry
            .get_mut(pdi)
            .expect("just registered")
            .asset_entries = entries;
        Ok(())
    }
}
