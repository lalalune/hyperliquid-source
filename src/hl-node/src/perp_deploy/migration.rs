//! `migrateDexQuoteToken` (raw 16, `0x2c44c50`): a DEX that its deployer
//! disabled gets a successor with another collateral token. The successor has
//! the assets and margin tables of the old DEX and no users. Evidence:
//! `research/work-items/RE-007-i3920-migrate-quote-token`.

use super::*;

/// The collateral that a DEX must have to migrate (`0x2c45086`), by the
/// network byte at exchange +0xb9a.
fn required_collateral(kind: u8) -> Option<u64> {
    match kind {
        0 => Some(4),
        1 | 2 => None,
        _ => Some(0x168),
    }
}

impl Deployment {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn migrate(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        spot: &SpotClearinghouse,
        quotes: Option<&QuoteTokenState>,
        name: &str,
        new_name: &str,
        schema: &Schema,
    ) -> Result<(), Failure> {
        let pdi = self
            .registry
            .pdi_by_name(name)
            .ok_or(Failure::Tag(TAG_UNKNOWN_DEX))?;
        self.registry.authorize_hip3_action(
            pdi,
            Hip3DeployAction::MigrateDexQuoteToken,
            &signer,
        )?;
        if new_name.len() > 100 {
            return Err(Failure::Tag(TAG_COIN_TOO_LONG));
        }
        let row = self.registry.get(pdi)?;
        let DexMetadata::Hip3 {
            limits,
            schema: old,
            state,
            ..
        } = &row.metadata
        else {
            return Err(Failure::Tag(0x156));
        };
        if state.m {
            return Err(Failure::Tag(0x156));
        }
        let (limits, used, deployer) = (*limits, state.n_reserve_deployments_used, old.deployer);
        let collateral = row.clearinghouse.collateral;
        let kind = network(block.chain) as u8;
        if required_collateral(kind).is_some_and(|token| token != collateral) {
            return Err(Failure::Tag(0x101));
        }
        let registration = registry::AssetRegistration {
            route: AssetRegistrationRoute::PrepareNew,
            caller: signer,
            deployer,
        };
        let (class, flag8, flag9) = self.inputs.class(deployer);
        registration.check_creation_class(flag8.into(), flag9.into(), |_| class)?;
        self.require_stake(deployer, None, block, spot, quotes)?;
        let quotes = quotes.ok_or_else(|| Failure::Refuse("unknown quote token status".into()))?;
        if usize::try_from(collateral).is_ok_and(|token| quotes.status.get(&token) == Some(&0)) {
            // quote token is not disabled
            return Err(Failure::Tag(0xf0));
        }

        // Every asset starts with the mark price of the old one, as the text
        // of its binary64 value.
        let house = &row.clearinghouse.house;
        let assets: Vec<_> = house
            .metadata
            .assets
            .records
            .iter()
            .zip(&house.oracle)
            .map(|(record, lanes)| {
                let suffix = record.name.iter().skip_while(|&&byte| byte != b':');
                let name = new_name.bytes().chain(suffix.copied()).collect();
                let unit = 10f64.powi(6 - i32::from(record.decimals));
                let price = (lanes[1].values[0] as f64 / unit).to_string();
                (
                    AssetRecord {
                        name,
                        ..record.clone()
                    },
                    price,
                )
            })
            .collect();
        let tables: Vec<_> = margin_tables::rows(&house.metadata.tables)
            .into_iter()
            .filter(|(id, _)| *id > 50)
            .map(|(_, table)| RawMarginTable {
                description: table.0.name.clone(),
                margin_tiers: table.tiers(),
            })
            .collect();

        let supported = enabled(quotes);
        let names_68: Vec<_> = self.inputs.names_68.iter().map(String::as_str).collect();
        let names_38: Vec<_> = self.inputs.names_38.iter().map(String::as_str).collect();
        let creation = CreationInputs {
            perp_count: self.registry.len(),
            full_name: &schema.full_name,
            collateral: schema.collateral,
            asset_count: spot.tokens.len() as u64,
            flag_4d: u8::from(schema.star),
            exchange_b9a: kind,
            supported_collateral: &supported,
        };
        if schema.star {
            let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
            index_main(main, block.perps);
        }
        let mut house = new_house(creation);
        for table in tables {
            margin_tables::insert(&mut house.metadata.tables, table, schema.collateral)
                .map_err(|error| Failure::Tag(error.tag()))?;
        }
        let mut state = new_state(block.now);
        // 0x38b4a40
        state.n_reserve_deployments_used = used;
        state.m = true;
        let construct = |pdi, collateral, _: &dex_registry::schema::Hip3Schema| {
            (pdi, new_pair(collateral, house, limits, state, schema.star))
        };
        let steps = assets.iter().map(|(record, price)| {
            let request = admission::AssetRequest {
                rules: Admission {
                    prefix: new_name,
                    kind,
                    require_flag: self.inputs.require_isolated,
                },
                record,
                value: price,
                stamp: stamp(block.now),
            };
            Step(request.indexed_step(decimal, |_| None))
        });
        let mut steps: Vec<_> = steps.collect();

        // The old DEX has this state while the new one is made (0x2c44d07),
        // so that its deployer may have another. A refusal takes it back.
        set_state(&mut self.registry, pdi, DisabledState::M)?;
        let made = self.registry.register_with_assets(
            &registration,
            new_name,
            || {
                let names = CreationNames {
                    rows_68: &names_68,
                    rows_38: &names_38,
                };
                (creation, names, schema.updater)
            },
            construct,
            &mut steps,
        );
        if made.is_err() {
            set_state(&mut self.registry, pdi, DisabledState::UserDisabled)?;
        }
        made?;
        Ok(())
    }
}

fn set_state(
    registry: &mut DexRegistry<Market>,
    pdi: Pdi,
    value: DisabledState,
) -> Result<(), Failure> {
    if let DexMetadata::Hip3 { state, .. } = &mut registry.get_mut(pdi)?.metadata {
        state.disabled_state = value;
    }
    Ok(())
}
