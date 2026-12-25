//! Signed spotDeploy registerToken and registerToken2 on Linux node #115.
//! The block path has resolved the signer, admitted the nonce and checked the
//! effective user. RE-007-i3920-spot-token-registration records both arms and
//! the ordering around the common 0x3c48b40 registration function.

use std::collections::BTreeMap;

use action_dispatch::gossip_bid::Slot;
use action_dispatch::l1_vote::{TOKEN_NAME_ERROR, token_name_valid};
use action_dispatch::outcome::NewToken;
use action_dispatch::selection::DispatchError;
use action_wire::Address;
use action_wire::user::nested::{NestedAction, SpotDeploy, TokenSpec as WireSpec};
use clearinghouse::spot_clearinghouse::{SpotClearinghouse, SpotTokenSpec};
use dex_registry::registry::RegistrationContext;
use exchange::clock::ExchangeTime;
use node115_token_id::{MAX_INDEX, TokenSpec, token_id};
use node115_token_name_gate::policy::validate_spec_policy;

use crate::block_actions::native_token;
use crate::l1_validators::L1Validators;
use crate::ledgers::{put, take};
use crate::perp_deploy::Block;
use crate::perp_ledger::PerpLedger;
use crate::quote_tokens::TAG_TEXT;
use crate::register_asset_fee::{RegistrationCharge, pay_registration_fee};
use crate::spot_deploy::DeployGate;
use crate::spot_deployment::{SpotMarketInputs, deploy_tag, registration_time, selected};
use crate::spot_pairs::{PairToken, Registrant, TAG_NO_AUCTION, TAG_UNAFFORDABLE};
use crate::spot_send::TokenIds;

// Both signed callers pass this share in R8. It is also the upper bound at
// 0x3c48bc3. These arms have no wire field for an alternative share.
const FEE_SHARE: u64 = 100_000;
const TAG_TOO_LONG: u16 = 0x158;
const TAG_GAS_RANGE: u16 = 0x154;
const TAG_PRICE_ABOVE_LIMIT: u16 = 0x18e;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    spec: SpotTokenSpec,
    max_gas: Option<u64>,
    full_name: Option<String>,
}

impl Request {
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let (spec, max_gas, full_name) = match NestedAction::decode(bytes)? {
            NestedAction::SpotDeploy(SpotDeploy::RegisterToken(spec)) => (spec, None, None),
            NestedAction::SpotDeploy(SpotDeploy::RegisterToken2 {
                spec,
                max_gas,
                full_name,
            }) => (spec, Some(max_gas), full_name.map(str::to_owned)),
            _ => return None,
        };
        let WireSpec {
            name,
            sz_decimals,
            wei_decimals,
        } = spec;
        let spec = SpotTokenSpec {
            name: name.to_owned(),
            sz_decimals,
            wei_decimals,
        };
        Some(Self {
            spec,
            max_gas,
            full_name,
        })
    }

    fn action(&self) -> SpotDeploy<'_> {
        let spec = WireSpec {
            name: &self.spec.name,
            sz_decimals: self.spec.sz_decimals,
            wei_decimals: self.spec.wei_decimals,
        };
        match self.max_gas {
            Some(max_gas) => SpotDeploy::RegisterToken2 {
                spec,
                max_gas,
                full_name: self.full_name.as_deref(),
            },
            None => SpotDeploy::RegisterToken(spec),
        }
    }

    // 0x25d5bb0 and 0x2c56db0. The extended arm checks 100 bytes before
    // the name and decimal guards. The sink's 50-byte bound comes later.
    fn precheck(&self) -> Result<(), u16> {
        if self.full_name.as_ref().is_some_and(|text| text.len() > 100) {
            return Err(TAG_TOO_LONG);
        }
        if !token_name_valid(self.spec.name.as_bytes()) {
            return Err(TOKEN_NAME_ERROR);
        }
        if self.spec.sz_decimals > self.spec.wei_decimals || self.spec.wei_decimals > 10 {
            return Err(TAG_TEXT);
        }
        if self.max_gas.is_some_and(|gas| gas >= u64::MAX / 20) {
            return Err(TAG_GAS_RANGE);
        }
        Ok(())
    }
}

/// The fields of a registered token outside SpotTokenSpec and PairToken.
/// Preexisting token rows may lack this extra metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRegistration {
    pub full_name: Option<String>,
    pub time: ExchangeTime,
    pub gas_wei: u64,
    pub gas_token: usize,
}

/// Distinct from the pair and HIP-3 auctions. None for this entire input
/// means the node lacks the snapshot. A known empty auction rejects a payer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotTokenInputs {
    pub auction: Option<Slot>,
    pub reservations: BTreeMap<String, Address>,
    pub allow_duplicate_names: bool,
    pub registrations: BTreeMap<usize, TokenRegistration>,
}

type AuctionRow = (Option<u64>, [u64; 4], (usize, Option<[u8; 4]>));
type RegistrationRow = (Option<String>, [u32; 3], (u64, usize));

impl SpotTokenInputs {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let auction = self.auction.as_ref().map(|a| {
            (
                a.paid,
                [a.bucket_millis, a.bucket_id, a.start_price, a.floor],
                (a.token, a.ip.map(|ip| ip.octets())),
            )
        });
        put(&mut out, auction);
        put(&mut out, (&self.reservations, self.allow_duplicate_names));
        let rows = self
            .registrations
            .iter()
            .map(|(&i, r)| (i, (&r.full_name, r.time.words(), (r.gas_wei, r.gas_token))));
        put(&mut out, rows.collect::<BTreeMap<_, _>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let auction = take::<Option<AuctionRow>>(input)?.map(
            |(paid, [bucket_millis, bucket_id, start_price, floor], (token, ip))| Slot {
                paid,
                bucket_millis,
                bucket_id,
                start_price,
                token,
                floor,
                ip: ip.map(Into::into),
            },
        );
        let (reservations, allow_duplicate_names) = take(input)?;
        let mut registrations = BTreeMap::new();
        for (i, (full_name, words, (gas_wei, gas_token))) in
            take::<BTreeMap<usize, RegistrationRow>>(input)?
        {
            let time = ExchangeTime::from_words(words).ok_or("invalid token registration time")?;
            registrations.insert(
                i,
                TokenRegistration {
                    full_name,
                    time,
                    gas_wei,
                    gas_token,
                },
            );
        }
        Ok(Self {
            auction,
            reservations,
            allow_duplicate_names,
            registrations,
        })
    }

    // 0x2c4e2c0, called with the reserve and skip flags clear. Only the
    // all-zero sender bypasses the auction. The validator check comes later.
    fn charge(
        &self,
        spot: &SpotClearinghouse,
        signer: Address,
        now: ExchangeTime,
        limit: Option<u64>,
    ) -> Result<Result<Option<RegistrationCharge>, u16>, String> {
        if signer == [0; 20] {
            return Ok(Ok(None));
        }
        let Some(auction) = &self.auction else {
            return Ok(Err(TAG_NO_AUCTION));
        };
        let price = match auction.quote(Some(registration_time(now)?)) {
            Ok(price) => price,
            Err(DispatchError::Rejected(tag)) => return Ok(Err(tag)),
            Err(error) => return Err(format!("token deploy auction: {error:?}")),
        };
        if limit.is_some_and(|max| price > max) {
            return Ok(Err(TAG_PRICE_ABOVE_LIMIT));
        }
        if !spot.spot_hold_fits_total(&signer, auction.token, price) {
            return Ok(Err(TAG_UNAFFORDABLE));
        }
        Ok(Ok(Some(RegistrationCharge {
            price,
            token: auction.token,
            reserve: false,
        })))
    }
}

/// The block path records success or the error tag. The new index returned
/// by 0x2948caf is also the value stored in the existing spotSend ID map.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply(
    request: Request,
    signer: Address,
    block: &Block<'_>,
    spot: &mut SpotClearinghouse,
    market: Option<&mut SpotMarketInputs>,
    inputs: Option<&mut SpotTokenInputs>,
    ids: &mut TokenIds,
    class: (u8, bool, bool),
) -> Result<Result<(), u16>, String> {
    let market = market.ok_or("spotDeploy market inputs are not known")?;
    let (class, class_4_open, other_classes_open) = class;
    let gate = DeployGate {
        switched_off: market.switched_off,
        classes: [(signer, class)].into(),
        class_4_open,
        other_classes_open,
        ..DeployGate::default()
    };
    // Neither arm has an existing token subject. The owner gate therefore
    // never reads this flag. 0x2c54de0 resolves the validator after the quote.
    let by = Registrant {
        sender: signer,
        validator: false,
    };
    if let Err(reason) = gate.admit(&market.pairs, by, &request.action())? {
        return Ok(Err(deploy_tag(reason)));
    }
    if let Err(tag) = request.precheck() {
        return Ok(Err(tag));
    }
    if request.spec.name == "HYPE" && native_token(spot).is_some() {
        return Ok(Err(TAG_TEXT));
    }
    market.check_rows(spot)?;
    let inputs = inputs.ok_or("spotDeploy token registration inputs are not known")?;
    Register {
        spot,
        market,
        inputs,
        ids,
    }
    .commit(request, signer, block.now, block.validators, block.perps)
}

/// `0x2c54de0` for the zero address, which `0x2c5cce0` hands it: a token of an outcome. It does not
/// pay, and the checks of the signed action do not hold.
pub(crate) fn register_outcome_token(
    token: NewToken,
    now: ExchangeTime,
    (spot, market, inputs, ids): (
        &mut SpotClearinghouse,
        &mut SpotMarketInputs,
        &mut SpotTokenInputs,
        &mut TokenIds,
    ),
    validators: &L1Validators,
    perps: &PerpLedger,
) -> Result<Result<(), u16>, String> {
    let NewToken {
        name,
        size_decimals: sz_decimals,
        wei_decimals,
        max_gas,
    } = token;
    let request = Request {
        spec: SpotTokenSpec {
            name,
            sz_decimals,
            wei_decimals,
        },
        max_gas: Some(max_gas),
        full_name: None,
    };
    let ledger = Register {
        spot,
        market,
        inputs,
        ids,
    };
    ledger.commit(request, [0; 20], now, validators, perps)
}

struct Register<'a> {
    spot: &'a mut SpotClearinghouse,
    market: &'a mut SpotMarketInputs,
    inputs: &'a mut SpotTokenInputs,
    ids: &'a mut TokenIds,
}

impl Register<'_> {
    fn commit(
        self,
        request: Request,
        signer: Address,
        now: ExchangeTime,
        validators: &L1Validators,
        perps: &PerpLedger,
    ) -> Result<Result<(), u16>, String> {
        let Self {
            spot,
            market,
            inputs,
            ids,
        } = self;
        let Request {
            spec,
            full_name,
            max_gas,
        } = request;
        let charge = match inputs.charge(spot, signer, now, max_gas)? {
            Ok(charge) => charge,
            Err(tag) => return Ok(Err(tag)),
        };
        // A zero address gets (0, native token or 0) at 0x2c54de0.
        let (gas_wei, gas_token) = match charge {
            Some(fee) => (fee.price, fee.token),
            None => (0, native_token(spot).unwrap_or(0)),
        };
        let validator = selected(validators)?.is_active_validator(&signer).is_ok();
        let deployer = (!validator && signer != [0; 20]).then_some(signer);
        if full_name
            .as_ref()
            .is_some_and(|text| text.is_empty() || text.len() > 50)
        {
            return Ok(Err(TAG_TEXT));
        }
        if perps.markets.iter().any(|asset| asset.name == spec.name) {
            return Ok(Err(TAG_TEXT));
        }
        let index = spot.tokens.len();
        let borrowed = TokenSpec {
            name: &spec.name,
            sz_decimals: spec.sz_decimals,
            wei_decimals: spec.wei_decimals,
        };
        let owner = |s: &TokenSpec<'_>| inputs.reservations.get(s.name).copied();
        if validate_spec_policy(&borrowed, index as u64, deployer.as_ref(), owner).is_err() {
            return Ok(Err(TAG_TEXT));
        }
        if !inputs.allow_duplicate_names && spot.tokens.iter().any(|row| row.name == spec.name) {
            return Ok(Err(TAG_TEXT));
        }
        if index as u64 > MAX_INDEX {
            return Ok(Err(TAG_TEXT));
        }
        let id = token_id(&borrowed, index as u64)
            .map_err(|_| "token name outside MessagePack range")?;
        if inputs.registrations.contains_key(&index) {
            return Err("spotDeploy token registration metadata extends beyond the ledger".into());
        }
        let std::collections::btree_map::Entry::Vacant(vacant) = ids.entry(id) else {
            return Ok(Err(TAG_TEXT));
        };
        vacant.insert(index);
        inputs.reservations.remove(&spec.name);
        inputs.registrations.insert(
            index,
            TokenRegistration {
                full_name,
                time: now,
                gas_wei,
                gas_token,
            },
        );
        market.pairs.tokens.push(PairToken {
            listed: Vec::new(),
            deployer,
            deployer_trading_fee_share: FEE_SHARE,
        });
        spot.tokens.push(spec);

        // 0x2c52070..0x2c523ca. A late failure to reserve the fee returns
        // 0x18f after the token, its ID and reservation changes have committed.
        if let Some(charge) = charge {
            let mut context = RegistrationContext {
                tag: 0,
                price: 0,
                token: charge.token as u64,
            };
            if let Err(tag) = pay_registration_fee(spot, signer, charge, Some(&mut context)) {
                return Ok(Err(tag));
            }
            if let Some(auction) = &mut inputs.auction {
                auction.paid = Some(context.price);
            }
        }
        Ok(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::spot_clearinghouse::SpotBalance;
    use global_constants::ChainName;
    use node115_daycount_date::node115_date_from_ce_days;

    const OWNER: Address = [11; 20];
    const VALIDATOR: Address = [183; 20];
    const ZERO: Address = [0; 20];

    fn now() -> ExchangeTime {
        ExchangeTime::from_words([node115_date_from_ce_days(739_252), 8, 9_000_007]).unwrap()
    }

    fn req(name: &str) -> Request {
        let spec = SpotTokenSpec {
            name: name.into(),
            sz_decimals: 2,
            wei_decimals: 7,
        };
        Request {
            spec,
            max_gas: None,
            full_name: None,
        }
    }

    fn extended(name: &str, gas: u64, text: Option<&str>) -> Request {
        Request {
            max_gas: Some(gas),
            full_name: text.map(str::to_owned),
            ..req(name)
        }
    }

    #[derive(Default)]
    struct State {
        spot: SpotClearinghouse,
        market: SpotMarketInputs,
        inputs: SpotTokenInputs,
        ids: TokenIds,
        perps: PerpLedger,
        class: (u8, bool, bool),
    }

    impl State {
        fn run(&mut self, signer: Address, request: Request) -> Result<(), u16> {
            let block = Block {
                effective_user: signer,
                staking_links: &Default::default(),
                chain: ChainName::Mainnet,
                now: now(),
                validators: &L1Validators::sample(),
                perps: &self.perps,
                sub_accounts: &Default::default(),
                volumes: &Default::default(),
                withdrawals: &Default::default(),
                delegations: &Default::default(),
                main: &Default::default(),
                vaults: &Default::default(),
            };
            apply(
                request,
                signer,
                &block,
                &mut self.spot,
                Some(&mut self.market),
                Some(&mut self.inputs),
                &mut self.ids,
                self.class,
            )
            .unwrap()
        }

        fn fund(&mut self, user: Address, total: u64) {
            self.spot.user_states.entry(user).or_default().insert(
                0,
                SpotBalance {
                    total,
                    hold: 30,
                    entry_ntl: 7,
                },
            );
        }

        fn ready() -> Self {
            let mut s = Self::default();
            let mut first = req("USDC");
            first.spec.sz_decimals = 8;
            first.spec.wei_decimals = 8;
            assert_eq!(s.run(ZERO, first), Ok(()));
            assert_eq!(s.run(ZERO, req("PURR")), Ok(()));
            s.inputs.auction = Some(Slot {
                bucket_millis: 1000,
                bucket_id: now().unix_millis() / 1000,
                start_price: 100,
                floor: 100,
                token: 0,
                ..Default::default()
            });
            s.fund(OWNER, 130);
            s
        }

        fn unpaid(&self) {
            assert_eq!(self.spot.tokens.len(), 2);
            assert_eq!(self.market.pairs.tokens.len(), 2);
            assert_eq!(self.ids.len(), 2);
            assert_eq!(self.inputs.registrations.len(), 2);
            assert!(self.spot.token_fees_collected.is_empty());
            assert_eq!(self.inputs.auction.as_ref().unwrap().paid, None);
        }
    }

    #[test]
    fn both_wire_forms_and_only_registration_arms() {
        let wire =
            include_str!("../../../research/work-items/RE-005-node115-spot-deploy/actions.tsv");
        let mut count = [0; 2];
        for row in wire.lines().skip(1) {
            let fields: Vec<_> = row.split('\t').collect();
            let arm = fields[0].parse::<usize>().unwrap();
            for hex in &fields[2..4] {
                let mut bytes: Vec<_> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                let request = Request::decode(&bytes);
                if arm < 2 {
                    let r = request.unwrap();
                    assert_eq!(r.max_gas.is_some(), arm == 1);
                    assert_eq!(
                        Some(NestedAction::SpotDeploy(r.action())),
                        NestedAction::decode(&bytes)
                    );
                    count[arm] += 1;
                } else {
                    assert_eq!(request, None);
                }
                bytes.push(0);
                assert_eq!(Request::decode(&bytes), None);
            }
        }
        assert_eq!(count, [24, 24]);
    }

    #[test]
    fn switch_class_and_outer_spec_precede_auction() {
        let mut s = State::default();
        s.class = (4, false, true);
        s.market.switched_off = true;
        let bad = extended("a", u64::MAX, Some(&"A".repeat(101)));
        assert_eq!(s.run(OWNER, bad.clone()), Err(0x108));
        s.market.switched_off = false;
        assert_eq!(s.run(OWNER, bad.clone()), Err(0x185));
        s.class = (3, true, false);
        assert_eq!(s.run(OWNER, bad.clone()), Err(0x185));
        s.class = (3, false, true);
        assert_eq!(s.run(OWNER, bad), Err(0x158));
        assert_eq!(
            s.run(OWNER, extended("a", u64::MAX, Some(&"A".repeat(100)))),
            Err(0xfb)
        );
        for name in ["", "1", "Aa", "A1B", "ABCDEFG", "É"] {
            assert_eq!(s.run(OWNER, req(name)), Err(0xfb));
        }
        let mut r = extended("ABCDE9", u64::MAX, None);
        r.spec.wei_decimals = 1;
        assert_eq!(s.run(OWNER, r.clone()), Err(0xee));
        r.spec.wei_decimals = 11;
        assert_eq!(s.run(OWNER, r.clone()), Err(0xee));
        r.spec.wei_decimals = 10;
        r.max_gas = Some(u64::MAX / 20);
        assert_eq!(s.run(OWNER, r.clone()), Err(0x154));
        r.max_gas = Some(u64::MAX / 20 - 1);
        assert_eq!(s.run(OWNER, r), Err(0x190));
        assert_eq!(s.run(OWNER, req("A")), Err(0x190));
        assert_eq!(s.run(ZERO, req("USDC")), Err(0xee));
        assert!(s.spot.tokens.is_empty());
    }

    #[test]
    fn auction_price_cap_balance_then_registration() {
        let mut s = State::ready();
        s.fund(OWNER, 129);
        let r = extended("A", 99, Some(""));
        let slot = s.inputs.auction.as_mut().unwrap();
        slot.paid = Some(0);
        slot.bucket_id += 1;
        assert_eq!(s.run(OWNER, r.clone()), Err(0x18c));
        s.inputs.auction.as_mut().unwrap().paid = None;
        assert_eq!(s.run(OWNER, r.clone()), Err(0x18d));
        s.inputs.auction.as_mut().unwrap().bucket_id -= 1;
        assert_eq!(s.run(OWNER, r), Err(0x18e));
        assert_eq!(s.run(OWNER, extended("A", 100, Some(""))), Err(0x18f));
        s.fund(OWNER, 130);
        for full in ["", &"x".repeat(51), &"é".repeat(26)] {
            assert_eq!(s.run(OWNER, extended("A", 100, Some(full))), Err(0xee));
        }
        s.unpaid();
        assert_eq!(s.spot.user_balance(&OWNER, 0).total, 130);
        assert_eq!(
            s.run(OWNER, extended("A", 100, Some(&"é".repeat(25)))),
            Ok(())
        );
        assert_eq!(s.inputs.registrations[&2].full_name, Some("é".repeat(25)));
    }

    #[test]
    fn payment_follows_index_owner_and_row_commit() {
        let mut s = State::ready();
        s.inputs.reservations.insert("HL1".into(), OWNER);
        let mut wrong = OWNER;
        wrong[19] ^= 1;
        s.fund(wrong, 130);
        assert_eq!(s.run(wrong, req("HL1")), Err(0xee));
        s.unpaid();
        assert_eq!(s.inputs.reservations["HL1"], OWNER);
        assert_eq!(s.run(OWNER, req("HL1")), Ok(()));
        let id = token_id(
            &TokenSpec {
                name: "HL1",
                sz_decimals: 2,
                wei_decimals: 7,
            },
            2,
        )
        .unwrap();
        assert_eq!(s.ids.get(&id), Some(&2));
        assert!(!s.inputs.reservations.contains_key("HL1"));
        assert_eq!(s.spot.tokens[2].name, "HL1");
        assert_eq!(
            s.market.pairs.tokens[2],
            PairToken {
                listed: Vec::new(),
                deployer: Some(OWNER),
                deployer_trading_fee_share: 100_000
            }
        );
        assert_eq!(
            s.inputs.registrations[&2],
            TokenRegistration {
                full_name: None,
                time: now(),
                gas_wei: 100,
                gas_token: 0
            }
        );
        assert_eq!(
            s.spot.user_balance(&OWNER, 0),
            SpotBalance {
                total: 30,
                hold: 30,
                entry_ntl: 7
            }
        );
        assert_eq!(s.inputs.auction.as_ref().unwrap().paid, Some(100));
        assert_eq!(s.spot.token_fees_collected[&0], 100);
        assert_eq!(s.run(OWNER, req("NEXT")), Err(0x18c));
    }

    #[test]
    fn validator_still_pays_and_zero_sender_uses_native_fallback() {
        let mut s = State::ready();
        assert_eq!(s.run(OWNER, req("HYPE")), Err(0xee));
        assert_eq!(s.run(VALIDATOR, req("HYPE")), Err(0x18f));
        s.fund(VALIDATOR, 130);
        assert_eq!(s.run(VALIDATOR, req("HYPE")), Ok(()));
        assert_eq!(s.market.pairs.tokens[2].deployer, None);
        assert_eq!(s.spot.token_fees_collected[&0], 100);
        assert_eq!(s.run(OWNER, req("HYPE")), Err(0xee));
        assert_eq!(s.run(ZERO, req("NEXT")), Ok(()));
        let row = &s.inputs.registrations[&3];
        assert_eq!((row.gas_wei, row.gas_token), (0, 2));
        assert_eq!(s.market.pairs.tokens[3].deployer, None);
        assert_eq!(s.spot.token_fees_collected[&0], 100);
    }

    #[test]
    fn main_asset_duplicate_name_and_imported_id_are_independent() {
        use crate::perp_ledger::PerpMarket;
        let mut s = State::ready();
        s.perps.markets.push(PerpMarket {
            name: "COIN".into(),
            sz_decimals: 1,
            margin_table: 0,
            oracle_px: 0,
            mark_px: 0,
        });
        assert_eq!(s.run(OWNER, req("COIN")), Err(0xee));
        s.unpaid();
        s.perps.markets.clear();
        assert_eq!(s.run(ZERO, req("COIN")), Ok(()));
        assert_eq!(s.run(OWNER, req("COIN")), Err(0xee));
        s.inputs.allow_duplicate_names = true;
        let id = token_id(
            &TokenSpec {
                name: "COIN",
                sz_decimals: 2,
                wei_decimals: 7,
            },
            3,
        )
        .unwrap();
        s.ids.insert(id, 1);
        assert_eq!(s.run(OWNER, req("COIN")), Err(0xee));
        assert_eq!(s.ids[&id], 1);
        assert_eq!(s.spot.tokens.len(), 3);
        s.ids.remove(&id);
        assert_eq!(s.run(OWNER, req("COIN")), Ok(()));
        assert_eq!(s.ids[&id], 3);
    }

    #[test]
    fn zero_price_late_invalid_token_keeps_registration() {
        let mut s = State::ready();
        s.inputs.auction = Some(Slot {
            token: 3,
            bucket_millis: 1000,
            ..Default::default()
        });
        s.inputs.reservations.insert("DAY".into(), OWNER);
        assert_eq!(s.run(OWNER, req("DAY")), Err(0x18f));
        assert_eq!(s.spot.tokens[2].name, "DAY");
        assert_eq!(s.market.pairs.tokens.len(), 3);
        assert_eq!(s.ids.len(), 3);
        assert!(!s.inputs.reservations.contains_key("DAY"));
        assert_eq!(s.inputs.registrations[&2].gas_token, 3);
        assert_eq!(s.inputs.auction.as_ref().unwrap().paid, None);
        assert!(s.spot.token_fees_collected.is_empty());
    }

    #[test]
    fn checkpoint_preserves_metadata_and_rejects_bad_time() {
        let mut s = State::ready();
        s.inputs.reservations.insert("USDH".to_owned(), OWNER);
        s.inputs.allow_duplicate_names = true;
        s.spot.token_fees_collected.insert(0, u64::MAX - 1);
        assert_eq!(s.run(OWNER, extended("APP", 100, Some("App"))), Ok(()));
        assert_eq!(s.spot.token_fees_collected[&0], u64::MAX);
        let bytes = s.inputs.encode();
        let mut input = bytes.as_slice();
        assert_eq!(SpotTokenInputs::decode(&mut input).unwrap(), s.inputs);
        assert!(input.is_empty());
        assert!(SpotTokenInputs::decode(&mut &bytes[..bytes.len() - 1]).is_err());
        let mut invalid = Vec::new();
        put(&mut invalid, None::<AuctionRow>);
        put(&mut invalid, (&s.inputs.reservations, true));
        let rows: BTreeMap<usize, RegistrationRow> = [(0, (None, [0; 3], (0, 0)))].into();
        put(&mut invalid, rows);
        assert!(SpotTokenInputs::decode(&mut invalid.as_slice()).is_err());
    }
}
