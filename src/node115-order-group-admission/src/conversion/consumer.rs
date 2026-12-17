//! #115 0x55650b0 through rejection or the next preparation handoff.
pub mod market_flags;
pub mod spot_limits;
pub mod users;
use super::{
    batch::{Book, Error, Snapshot},
    storage::{Buffers, Heap, Storage},
    Batch, Image, InputRow, PreparedRow, ProjectionError,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// Original descriptors are still live at the call to 0x5932490.
    Spot,
    /// Successful 0x59316a0 result before downstream book updates.
    Perp {
        rows: Vec<PreparedRow>,
        result: Image,
    },
    /// Native vector words and the single owned item at its pointer.
    Rejected { descriptor: [u64; 3], item: Image },
}

pub struct Caller {
    /// State +0x4e1c, outside the shorter activation snapshot.
    pub spot_disabled: u8,
    /// Initialized bytes at the consumer's rsp+0x80.
    pub result: Image,
    /// Separate slot at the preparation helper's rsp+0x40.
    pub scratch: Image,
}

fn reject(heap: &mut impl Heap, item: Image) -> Result<Handoff, Error> {
    let pointer = heap.malloc(112);
    if pointer == 0 {
        return Err(ProjectionError::AllocationFailed { bytes: 112 }.into());
    }
    Ok(Handoff::Rejected {
        descriptor: [1, pointer, 1],
        item,
    })
}

impl<'a> Book<'a> {
    /// The original descriptors must be valid for the supplied slice and
    /// heap trace. Cold exits stop before any unwind cleanup.
    pub fn route(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        mut caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<Handoff, Error> {
        let status: u16 = if let Some(first) = rows.first() {
            let id = u32::from_le_bytes(first[32..36].try_into().unwrap());
            if id < 10_000 || (110_000..100_000_000).contains(&id) {
                return match self.prepare_checked(
                    input,
                    rows,
                    Storage::Track(heap),
                    snapshot,
                    &mut caller.result,
                    caller.scratch,
                )? {
                    Batch::Prepared(rows) => Ok(Handoff::Perp {
                        rows,
                        result: caller.result,
                    }),
                    // Preparation already released the input descriptors.
                    Batch::Rejected([item]) => reject(heap, item),
                };
            }
            if caller.spot_disabled == 0 {
                return Ok(Handoff::Spot);
            }
            0x108
        } else {
            0x6e
        };
        caller.result[..2].copy_from_slice(&status.to_le_bytes());
        let rejected = reject(heap, caller.result)?;
        let mut buffers = Buffers::new(Storage::Track(heap));
        buffers.release_input(input);
        buffers.reject(input);
        Ok(rejected)
    }
}

/// Progress through 0x5932490 with the original input still live at
/// either spot continuation. The prepared vector starts at [0, 8, 0].
#[derive(Debug, PartialEq, Eq)]
pub enum Stage {
    Outer(Handoff),
    /// At 0x59327ae before releasing the input.
    End,
    /// Arguments and initialized destination at the first 0x517c040.
    Convert {
        row: InputRow,
        identity: [u8; 20],
        destination: Image,
    },
}

impl<'a> Book<'a> {
    /// Continue enabled spot groups through priority and the first row
    /// discriminator. The priority scan sees even rows after a side sentinel.
    pub fn start_group(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<Stage, Error> {
        let mut destination = caller.scratch;
        match self.route(input, rows, caller, snapshot, heap)? {
            Handoff::Spot => (),
            other => return Ok(Stage::Outer(other)),
        }
        let config = self.registry.state[0x43c8..0x4408].try_into().unwrap();
        let bid = if input[80..84] == 3u32.to_le_bytes() {
            u32::from_le_bytes(input[84..88].try_into().unwrap())
        } else {
            0
        };
        super::priority::check(&mut destination, config, bid, rows);
        if destination[..2] != 0x1a2u16.to_le_bytes() {
            let mut buffers = Buffers::new(Storage::Track(heap));
            buffers.release_input(input);
            buffers.reject(input);
            return reject(heap, destination).map(Stage::Outer);
        }
        let row = rows[0]; // route rejects empty slices
        if row[54] == 2 {
            return Ok(Stage::End);
        }
        Ok(Stage::Convert {
            row,
            identity: self.identity,
            destination,
        })
    }
}

/// Spot price scaling at 0x517c112 consumes the resolver slot, while
/// local errors still target the preparation frame's priority result.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstAsset {
    Outer(Handoff),
    End,
    Scale {
        row: InputRow,
        identity: [u8; 20],
        market: u64,
        slot: Image,
        destination: Image,
    },
}

impl<'a> Book<'a> {
    /// Continue only the first spot row. A subsequent row can be in a
    /// different namespace and must be classified again.
    pub fn first_asset(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<FirstAsset, Error> {
        use super::spot::Lookup;
        let (row, identity, mut destination) =
            match self.start_group(input, rows, caller, snapshot, heap)? {
                Stage::Outer(other) => return Ok(FirstAsset::Outer(other)),
                Stage::End => return Ok(FirstAsset::End),
                Stage::Convert {
                    row,
                    identity,
                    destination,
                } => (row, identity, destination),
            };
        let external = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let key = if external < 110_000 {
            external - 10_000
        } else {
            external
        };
        let (mut slot, _) = snapshot.scratch(0);
        let market = self.spot.resolve(key.into()).map_err(|bounds| Error::Row {
            index: 0,
            cause: super::AdmissionError::Spot(bounds),
        })?;
        let item = if let Some(market) = market {
            if row[54] & 1 != 0 || !self.registry.restricted.contains(&identity) {
                slot[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                slot[8..16].copy_from_slice(&1u64.to_le_bytes());
                slot[16..24].copy_from_slice(&market.to_le_bytes());
                return Ok(FirstAsset::Scale {
                    row,
                    identity,
                    market,
                    slot,
                    destination,
                });
            }
            destination[..2].copy_from_slice(&0x19cu16.to_le_bytes());
            destination
        } else {
            slot[..2].copy_from_slice(&0x195u16.to_le_bytes());
            slot
        };
        // No prepared rows have been allocated on first-row failure.
        spot_failure(input, heap, item).map(FirstAsset::Outer)
    }
}

/// Additional fields of the same tables as SpotRegistry.
pub struct SpotMetadata<'a> {
    /// Second qword of each 32-byte market.
    pub quote_tokens: &'a [u64],
    /// Token bytes +0x48 and +0x49 in stride 0x158.
    pub decimals: &'a [[u8; 2]],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Scaled {
    Outer(Handoff),
    End,
    Ready(SpotOrder),
}

#[derive(Debug, PartialEq, Eq)]
pub struct SpotOrder {
    pub row: InputRow,
    pub identity: [u8; 20],
    pub market: u64,
    pub price: u64,
    pub lots: u64,
    pub price_step: u64,
    pub base_token: u64,
    pub slot: Image,
    pub destination: Image,
}

fn price_units(raw: u64, step: u64) -> Option<u64> {
    (raw >= step && raw.is_multiple_of(step)).then(|| raw / step)
}

fn spot_failure(input: &[u8; 88], heap: &mut impl Heap, item: Image) -> Result<Handoff, Error> {
    let mut buffers = Buffers::new(Storage::Track(heap));
    buffers.release_input(input);
    buffers.reject(input);
    reject(heap, item)
}

impl<'a> Book<'a> {
    /// Through 0x517c154. The token subtraction is checked before the
    /// ordinary price rejection. Only quantity permits a zero quotient.
    pub fn scale_first(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
        metadata: &SpotMetadata<'_>,
    ) -> Result<Scaled, Error> {
        use super::{spot::Bounds, AdmissionError};
        let (row, identity, market, mut slot, destination) =
            match self.first_asset(input, rows, caller, snapshot, heap)? {
                FirstAsset::Outer(other) => return Ok(Scaled::Outer(other)),
                FirstAsset::End => return Ok(Scaled::End),
                FirstAsset::Scale {
                    row,
                    identity,
                    market,
                    slot,
                    destination,
                } => (row, identity, market, slot, destination),
            };
        let cold = |cause| Error::Row { index: 0, cause };
        let index = market as usize;
        let quote = metadata
            .quote_tokens
            .get(index)
            .ok_or_else(|| cold(AdmissionError::Spot(Bounds::Market)))?;
        let token = |id: u64| {
            metadata
                .decimals
                .get(id as usize)
                .ok_or_else(|| cold(AdmissionError::Spot(Bounds::Token)))
        };
        let quote_digits = token(*quote)?[1];
        let base_digits = token(self.spot.first_tokens[index])?[0];
        let price_digits = quote_digits
            .checked_sub(base_digits)
            .ok_or_else(|| cold(AdmissionError::InvalidDecimals))?;
        let step = |digits: u8| 8u8.checked_sub(digits).map(|n| 10u64.pow(n.into()));
        let word = |offset: usize| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let mut fail = |mut item: Image, status: u16| {
            item[..2].copy_from_slice(&status.to_le_bytes());
            spot_failure(input, heap, item).map(Scaled::Outer)
        };
        let Some(price_step) = step(price_digits) else {
            return fail(slot, 0x69);
        };
        let Some(price) = price_units(word(16), price_step) else {
            return fail(slot, 0x69);
        };
        slot[8..16].copy_from_slice(&price.to_le_bytes());
        let quantity = word(24);
        let Some(size_step) = step(base_digits).filter(|&s| quantity.is_multiple_of(s)) else {
            return fail(slot, 0x6a);
        };
        let lots = quantity / size_step;
        slot[8..16].copy_from_slice(&lots.to_le_bytes());
        Ok(Scaled::Ready(SpotOrder {
            base_token: self.spot.first_tokens[index],
            row,
            identity,
            market,
            price,
            lots,
            price_step,
            slot,
            destination,
        }))
    }
}

/// Logical results of the table and conversion calls inside 0x5af1ba0.
/// All queries refer to the same snapshot as the resolved spot market.
pub trait SpotChecks {
    fn blocked_market(&self, market: u64) -> bool;
    fn blocked_user(&self, identity: &[u8; 20]) -> bool;
    fn token_class(&self, token: u64) -> u8;
    fn restrict_other_classes(&self) -> bool;
    fn blocked_token(&self, token: u64) -> bool;
    fn capacity(&self, token: u64) -> Option<u64>;
    fn amount(&self, token: u64, lots: u64) -> Option<u64>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum SpotChecked {
    Outer(Handoff),
    End,
    /// At 0x517c25e before side inversion and the next market query.
    Continue {
        row: InputRow,
        identity: [u8; 20],
        market: u64,
        price: u64,
        lots: u64,
        slot: Image,
        destination: Image,
        /// Only byte zero is active for tag two. Inactive bytes are zero.
        variant: [u8; 9],
    },
}

/// Additional checks on the registry used by Book::scale_first.
pub struct SpotPolicy<'a> {
    pub registry: &'a super::spot::SpotRegistry<'a>,
    /// Spot state +0x228. Only byte one restricts live outcomes.
    pub restriction: u8,
}

/// Additional singleton or indexed rows read by #115 0x3c09af0.
/// Both maps are projected by key, excluding hash and allocation state.
pub struct OutcomeLinks<'a> {
    /// Registry +0x48, value at +16 in a 24-byte entry.
    pub forward: &'a std::collections::BTreeMap<u64, u64>,
    /// Registry +0xd8, key +112 and associated outcome +48 (stride 120).
    pub reverse: &'a std::collections::BTreeMap<u64, u64>,
}

impl OutcomeLinks<'_> {
    fn blocks(&self, registry: &super::spot::SpotRegistry<'_>, token: u64) -> bool {
        let Some(outcome) = registry.token_outcomes.get(&token) else {
            return false;
        };
        self.forward
            .get(outcome)
            .and_then(|key| self.reverse.get(key))
            == Some(outcome)
    }
}

/// The only external query left when all other tables are supplied.
pub trait UserLookup {
    fn contains_user(&self, key: &users::Identity) -> bool;
}

impl UserLookup for users::Users {
    fn contains_user(&self, key: &users::Identity) -> bool {
        self.contains(key)
    }
}

impl<T: SpotChecks> UserLookup for T {
    fn contains_user(&self, key: &users::Identity) -> bool {
        self.blocked_user(key)
    }
}

/// Remaining frozen fields for first-row admission. Use users::Users
/// for the exchange identity index. All projections must describe the same state.
pub struct SpotAdmission<'a, C> {
    pub checks: &'a C,
    pub markets: &'a market_flags::MarketFlags,
    pub limits: &'a spot_limits::SpotLimits<'a>,
    pub restriction: u8,
    pub links: OutcomeLinks<'a>,
}

impl<'a> Book<'a> {
    /// Keep the original registry through both token checks, scaling
    /// and the capacity comparison, including owned failure handling.
    pub fn check_first(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
        state: &SpotAdmission<'_, impl UserLookup>,
    ) -> Result<SpotChecked, Error> {
        let scaled =
            self.scale_first(input, rows, caller, snapshot, heap, state.limits.metadata)?;
        scaled.check_with(
            input,
            heap,
            state.checks,
            &Tables {
                markets: Some(state.markets),
                limits: Some(state.limits),
                policy: Some(&SpotPolicy {
                    registry: &self.spot,
                    restriction: state.restriction,
                }),
                links: Some(&state.links),
                fallback: None,
            },
        )
    }
}

#[derive(Default)]
struct Tables<'a> {
    fallback: Option<&'a dyn SpotChecks>,
    markets: Option<&'a market_flags::MarketFlags>,
    limits: Option<&'a spot_limits::SpotLimits<'a>>,
    policy: Option<&'a SpotPolicy<'a>>,
    links: Option<&'a OutcomeLinks<'a>>,
}

impl Tables<'_> {
    // Partial snapshots always carry the provider for their omitted fields.
    fn missing(&self) -> &dyn SpotChecks {
        self.fallback.expect("partial admission requires checks")
    }
}

impl SpotOrder {
    fn before_capacity(
        &self,
        token: u64,
        checks: &impl UserLookup,
        tables: &Tables<'_>,
    ) -> Option<u16> {
        if self.lots == 0 {
            return Some(0x62);
        }
        if match tables.markets {
            Some(markets) => markets.flag(self.market as usize) != 0,
            None => tables.missing().blocked_market(self.market),
        } {
            return Some(0x75);
        }
        if self.row[54] != 0 {
            return Some(0x103);
        }
        if checks.contains_user(&self.identity) {
            return Some(0x1d);
        }
        let class = match tables.policy {
            Some(policy) => policy.registry.token_class(token),
            None => tables.missing().token_class(token),
        };
        match class {
            0 => (),
            1 => return Some(0x195),
            _ if tables.policy.map_or_else(
                || tables.missing().restrict_other_classes(),
                |p| p.restriction == 1,
            ) =>
            {
                return Some(0x193)
            }
            _ => (),
        }
        let blocked = match (tables.policy, tables.links) {
            (Some(policy), Some(links)) => links.blocks(policy.registry, token),
            _ => tables.missing().blocked_token(token),
        };
        if blocked {
            return Some(0x192);
        }
        None
    }

    fn check_size(
        &self,
        checks: &impl UserLookup,
        tables: &Tables<'_>,
    ) -> Result<Option<u16>, Error> {
        let token = self.base_token;
        if let Some(status) = self.before_capacity(token, checks, tables) {
            return Ok(Some(status));
        }
        let capacity = match tables.limits {
            Some(state) => state.capacities.get(token).copied(),
            None => tables.missing().capacity(token),
        };
        let Some(capacity) = capacity else {
            return Ok(Some(0x6a));
        };
        let amount = match tables.limits {
            Some(state) => state
                .metadata
                .checked_amount(token, self.lots)
                .map_err(|cause| Error::Row { index: 0, cause })?,
            None => tables.missing().amount(token, self.lots),
        };
        Ok(if amount.is_some_and(|amount| amount <= capacity / 2) {
            None
        } else {
            Some(0x6b)
        })
    }
}

impl Scaled {
    /// Consume the scale result with its original group and heap.
    /// The trigger call reuses the quantity scratch. An invalid client
    /// ID instead writes directly to the priority destination.
    pub fn check_spot(
        self,
        input: &[u8; 88],
        heap: &mut impl Heap,
        checks: &impl SpotChecks,
    ) -> Result<SpotChecked, Error> {
        self.check_with(
            input,
            heap,
            checks,
            &Tables {
                fallback: Some(checks),
                ..Default::default()
            },
        )
    }

    /// Resolve the quote flag directly from the market snapshot. Other
    /// queries are still supplied by the caller.
    pub fn check_indexed(
        self,
        input: &[u8; 88],
        heap: &mut impl Heap,
        checks: &impl SpotChecks,
        markets: &market_flags::MarketFlags,
    ) -> Result<SpotChecked, Error> {
        self.check_with(
            input,
            heap,
            checks,
            &Tables {
                fallback: Some(checks),
                markets: Some(markets),
                ..Default::default()
            },
        )
    }

    /// Use one frozen snapshot for scaling, quote flags and capacity.
    /// User and token classification still come from checks.
    pub fn check_limited(
        self,
        input: &[u8; 88],
        heap: &mut impl Heap,
        checks: &impl SpotChecks,
        markets: &market_flags::MarketFlags,
        limits: &spot_limits::SpotLimits<'_>,
    ) -> Result<SpotChecked, Error> {
        self.check_with(
            input,
            heap,
            checks,
            &Tables {
                fallback: Some(checks),
                markets: Some(markets),
                limits: Some(limits),
                ..Default::default()
            },
        )
    }

    /// Resolve both the ordinary market filter and the later outcome
    /// classification against the same immutable registry. Only user
    /// and token blocking still use the injected checks.
    pub fn check_classified(
        self,
        input: &[u8; 88],
        heap: &mut impl Heap,
        checks: &impl SpotChecks,
        markets: &market_flags::MarketFlags,
        limits: &spot_limits::SpotLimits<'_>,
        policy: &SpotPolicy<'_>,
    ) -> Result<SpotChecked, Error> {
        self.check_with(
            input,
            heap,
            checks,
            &Tables {
                fallback: Some(checks),
                markets: Some(markets),
                limits: Some(limits),
                policy: Some(policy),
                links: None,
            },
        )
    }

    fn check_with(
        self,
        input: &[u8; 88],
        heap: &mut impl Heap,
        checks: &impl UserLookup,
        tables: &Tables<'_>,
    ) -> Result<SpotChecked, Error> {
        let mut order = match self {
            Self::End => return Ok(SpotChecked::End),
            Self::Outer(result) => return Ok(SpotChecked::Outer(result)),
            Self::Ready(order) => order,
        };
        let mut variant: [u8; 9] = order.row[..9].try_into().unwrap();
        if order.row[9] == 2 {
            variant[1..].fill(0);
        } else {
            let raw = u64::from_le_bytes(variant[..8].try_into().unwrap());
            let Some(trigger) = price_units(raw, order.price_step) else {
                order.slot[..2].copy_from_slice(&0x69u16.to_le_bytes());
                return spot_failure(input, heap, order.slot).map(SpotChecked::Outer);
            };
            variant[..8].copy_from_slice(&trigger.to_le_bytes());
            order.slot[8..16].copy_from_slice(&trigger.to_le_bytes());
            order.slot[..9].copy_from_slice(&variant);
        }
        let failure = order.check_size(checks, tables)?;
        order.slot[..2].copy_from_slice(&failure.unwrap_or(0x1a2).to_le_bytes());
        if failure == Some(0x193) {
            order.slot[2] = 7;
        }
        match super::after_lookup(&order.row, order.slot, order.destination) {
            Ok(slot) => Ok(SpotChecked::Continue {
                row: order.row,
                identity: order.identity,
                market: order.market,
                price: order.price,
                lots: order.lots,
                slot,
                destination: order.destination,
                variant,
            }),
            Err(item) => spot_failure(input, heap, item).map(SpotChecked::Outer),
        }
    }
}

/// Next edge of the first spot conversion after the market query.
/// Reject carries the converter image before the preparation caller frees input.
#[derive(Debug, PartialEq, Eq)]
pub enum SpotPriceRoute {
    Reject(Image),
    Trigger { reference: u64, inverted_side: u8 },
    Classify { reference: u64, inverted_side: u8 },
}

impl SpotChecked {
    /// #115 0x517c25e. The query supplies RAX and the opaque low eight
    /// bytes of XMM0 on return from 0x3c11570. Only 0x6d copies that residue.
    /// Earlier terminal stages have no price edge. Keep self for later checks.
    pub fn price_route(
        &self,
        query: impl FnOnce(u64) -> (u64, [u8; 8]),
    ) -> Result<Option<SpotPriceRoute>, super::RouteError> {
        let Self::Continue {
            row,
            market,
            price,
            lots,
            destination,
            variant,
            ..
        } = self
        else {
            return Ok(None);
        };
        let inverted_side = row[53] ^ 1;
        let (reference, residue) = query(*market);
        if row[9] != 2 {
            return Ok(Some(SpotPriceRoute::Trigger {
                reference,
                inverted_side,
            }));
        }
        let reject = |code: u16, payload: Option<[u8; 8]>| {
            let mut image = *destination;
            image[..2].copy_from_slice(&code.to_le_bytes());
            if let Some(bytes) = payload {
                image[8..16].copy_from_slice(&bytes);
            }
            Ok(Some(SpotPriceRoute::Reject(image)))
        };
        let weight = match variant[0] {
            0 | 2 => 10,
            1 | 3 => 1,
            4 => return reject(0x85, None),
            _ => return Err(super::RouteError::UnknownSelector),
        };
        // check_size already rejected zero lots. The broad bound also
        // proves that the narrower price product below fits in u64.
        if price
            .max(&reference)
            .checked_mul(*lots)
            .is_none_or(|v| v > u64::MAX / 10)
        {
            return reject(0x6d, Some(residue));
        }
        let limit = weight * 50_000_000_000_000u64;
        if *price * *lots > limit {
            return reject(0x6c, Some((limit as f64 / 100_000_000.0).to_le_bytes()));
        }
        Ok(Some(SpotPriceRoute::Classify {
            reference,
            inverted_side,
        }))
    }
}
