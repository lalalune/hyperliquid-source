//! Input traversal and result routing in #115 0x59316a0. The helpers
//! supply complete initialized synthetic images. Their internal business
//! rules and native allocator are outside this projection.
use crate::{
    prepared::{finish, Checks},
    PreparedRow, ProjectionError,
};

pub mod asset;
pub mod batch;
pub mod consumer;
pub mod priority;
pub mod spot;
pub mod storage;

pub type InputRow = [u8; 56];
pub type Image = [u8; 112];

pub trait Conversion: Checks {
    fn precheck(&mut self, rows: &[InputRow], parameter: u32) -> Image;
    fn convert(&mut self, row: &InputRow, identity: &[u8; 20]) -> Image;
}

/// Logical ownership after the consumer's branch at 0x5565186.
/// Only status is defined for local or status-only late rejections.
/// Early helper failures retain all 112 bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Batch {
    Prepared(Vec<PreparedRow>),
    Rejected([Image; 1]),
}

fn successful(image: &Image) -> bool {
    image[..2] == 0x1a2u16.to_le_bytes()
}

/// The slice supplies the original descriptor's actual rows. The output
/// descriptor uses caller-supplied opaque capacity/pointer words because
/// Rust Vec allocation and native allocation are independent.
pub fn prepare(
    input: &[u8; 88],
    rows: &[InputRow],
    identity: &[u8; 20],
    descriptor: [u64; 2],
    helpers: &mut impl Conversion,
    output: &mut Image,
) -> Result<Batch, ProjectionError> {
    run(
        input,
        rows,
        descriptor.into(),
        helpers,
        output,
        Conversion::precheck,
        |helpers, _, row, _| Ok(helpers.convert(row, identity)),
    )
}

// The precheck and every conversion target the same caller slot at rsp+0x40.
fn run<H: Checks, E: From<ProjectionError>>(
    input: &[u8; 88],
    rows: &[InputRow],
    descriptor: storage::Storage<'_>,
    helpers: &mut H,
    output: &mut Image,
    precheck: impl FnOnce(&mut H, &[InputRow], u32) -> Image,
    mut convert: impl FnMut(&mut H, usize, &InputRow, Image) -> Result<Image, E>,
) -> Result<Batch, E> {
    let mode = u32::from_le_bytes(input[80..84].try_into().unwrap());
    if mode > 3 {
        return Err(ProjectionError::UnsupportedMode.into());
    }
    let parameter = if mode == 3 {
        u32::from_le_bytes(input[84..].try_into().unwrap())
    } else {
        0
    };
    let mut buffers = storage::Buffers::new(descriptor);
    let initial = precheck(helpers, rows, parameter);
    if !successful(&initial) {
        *output = initial;
        buffers.release_input(input);
        buffers.reject(input);
        return Ok(Batch::Rejected([initial]));
    }
    let mut prepared = Vec::new();
    let mut result = initial;
    for (index, row) in rows.iter().enumerate() {
        if row[54] == 2 {
            break;
        }
        result = convert(helpers, index, row, result)?;
        if !successful(&result) {
            *output = result;
            buffers.release_input(input);
            buffers.reject(input);
            return Ok(Batch::Rejected([result]));
        }
        buffers.reserve(prepared.len())?;
        prepared.push(result[8..80].try_into().unwrap());
    }
    buffers.release_input(input);
    let [capacity, pointer] = buffers.descriptor;
    let status = finish(input, capacity, pointer, &prepared, helpers, output)?;
    Ok(if status == 0x1a2 {
        Batch::Prepared(prepared)
    } else {
        buffers.reject(input);
        Batch::Rejected([*output])
    })
}

/// Values live on the successful path through 0x517b760. The trigger
/// helper's quotient is ignored for a limit row (kind 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Converted {
    pub asset: u64,
    pub price: u64,
    pub lots: u64,
    pub size_step: u64,
    pub trigger_price: u64,
}

impl Converted {
    /// Apply only the success stores after all checks, including the band
    /// check. The caller supplies initialized scratch bytes. Inactive input
    /// bytes copied by the target have no implied business meaning.
    pub fn success(&self, row: &InputRow, mut scratch: Image) -> Image {
        let size = u64::from_le_bytes(row[24..32].try_into().unwrap());
        scratch[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        scratch[8..16].copy_from_slice(&u64::from(size >= self.size_step).to_le_bytes());
        scratch[16..24].copy_from_slice(&self.lots.to_le_bytes());
        if row[9] == 2 {
            scratch[24..32].copy_from_slice(&row[..8]);
        } else {
            scratch[24..32].copy_from_slice(&self.trigger_price.to_le_bytes());
        }
        scratch[32..34].copy_from_slice(&row[8..10]);
        scratch[40..48].copy_from_slice(&self.price.to_le_bytes());
        scratch[48..56].copy_from_slice(&self.asset.to_le_bytes());
        scratch[56] = row[53] ^ 1;
        scratch[57] = row[54];
        scratch[58..75].copy_from_slice(&row[36..53]);
        scratch
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScaleError {
    /// Outside the metadata domain. The target takes a separate cold path.
    InvalidDecimals,
    Status(u16),
}

impl Converted {
    /// Numeric stage after metadata lookup, before 0x5aed4a0. Requires a
    /// valid variant layout. A successful scale does not authorize an order.
    pub fn scale(row: &InputRow, asset: u64, decimals: u8) -> Result<Self, ScaleError> {
        Self::scale_inner(row, asset, decimals).map_err(|e| match e {
            NumericFailure::Local(error) => error,
            NumericFailure::Trigger => ScaleError::Status(0x69),
        })
    }

    fn scale_inner(row: &InputRow, asset: u64, decimals: u8) -> Result<Self, NumericFailure> {
        if decimals > 6 {
            return Err(NumericFailure::Local(ScaleError::InvalidDecimals));
        }
        let word = |offset: usize| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let price_step = 10u64.pow(2 + u32::from(decimals));
        let size_step = 10u64.pow(8 - u32::from(decimals));
        let scaled_price = |raw: u64| {
            if raw == 0 || !raw.is_multiple_of(price_step) {
                Err(ScaleError::Status(0x69))
            } else {
                Ok(raw / price_step)
            }
        };
        let price = scaled_price(word(16)).map_err(NumericFailure::Local)?;
        let size = word(24);
        if !size.is_multiple_of(size_step) {
            return Err(NumericFailure::Local(ScaleError::Status(0x6a)));
        }
        let trigger_price = if row[9] == 2 {
            0
        } else {
            scaled_price(word(0)).map_err(|_| NumericFailure::Trigger)?
        };
        Ok(Self {
            asset,
            price,
            lots: size / size_step,
            size_step,
            trigger_price,
        })
    }
}

/// Branch following the market lookup at 0x517bb28. On continuation the
/// returned image is the reused helper slot, no longer a tagged result.
/// On rejection it is the caller's complete output image. Both buffers
/// must be initialized independently when modelling inactive bytes.
pub fn after_lookup(
    row: &InputRow,
    mut lookup: Image,
    mut destination: Image,
) -> Result<Image, Image> {
    if !successful(&lookup) {
        return Err(lookup);
    }
    if row[36] == 1 {
        let id = &row[37..53];
        if id.iter().all(|&byte| byte == 0) {
            destination[..2].copy_from_slice(&0x84u16.to_le_bytes());
            return Err(destination);
        }
        lookup[..16].copy_from_slice(id);
    }
    Ok(lookup)
}

/// Logical view of the two ordered sets and the market fields read by
/// 0x5aed4a0. The account row lookup remains external. The default byte
/// requires an already validated market and local asset index.
pub struct Market<'a> {
    pub halted: &'a std::collections::BTreeSet<u64>,
    pub users: &'a std::collections::BTreeSet<[u8; 20]>,
    pub limit: u64,
    pub account_word: u64,
    pub mode: u8,
    pub default_enabled: u8,
}

impl Converted {
    /// Produce the helper image consumed by after_lookup. The 24 bytes
    /// following the inner reason word come from separate stack scratch.
    /// Assumes the row is the input used for scaling, with a Boolean flag.
    pub fn lookup(
        &self,
        row: &InputRow,
        user: &[u8; 20],
        market: &Market<'_>,
        account: impl FnOnce(&[u8; 20], u64) -> Option<u32>,
        reason_tail: &[u8; 24],
        mut slot: Image,
    ) -> Image {
        let reducing = row[54] != 0;
        let status: u16 = if self.lots == 0 && !reducing {
            0x62
        } else if market.halted.contains(&self.asset) {
            0x75
        } else if market.account_word == 1 << 63 {
            0x1a2
        } else {
            let enabled = account(user, self.asset).unwrap_or(u32::from(market.default_enabled));
            let reason = match (enabled, market.mode, reducing) {
                (0, 0, _) => Some(22u64),
                (0, 1, false) => Some(21),
                _ => None,
            };
            if let Some(code) = reason {
                let external = self.external_asset();
                slot[4..8].copy_from_slice(&external.to_le_bytes());
                slot[8..16].copy_from_slice(&((1 << 63) | code).to_le_bytes());
                slot[16..40].copy_from_slice(reason_tail);
                0xc8
            } else if market.users.len() as u64 >= market.limit && !market.users.contains(user) {
                0x177
            } else {
                0x1a2
            }
        };
        slot[..2].copy_from_slice(&status.to_le_bytes());
        slot
    }
}

/// Cold exits and invalid premises are distinct from an order rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    DexBounds,
    MarkBounds,
    UnknownSelector,
}

/// Initialized fields of the input at rsp+0xf0 passed to 0x5b00f70.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PriceCheck {
    pub upper: u64,
    pub basis: u64,
    pub asset: u64,
    pub lots: u64,
    pub weight: u64,
    pub user: [u8; 20],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PriceRoute {
    Reject(Image),
    Trigger {
        mark: u64,
    },
    Limit {
        reference: u64,
        check: Option<PriceCheck>,
    },
}

impl Converted {
    /// After after_lookup succeeds. Supply the selected market's mark
    /// rows and the separate DEX vector length. Only selectors 0..=4
    /// have established targets in this limit jump table.
    pub fn price_route(
        &self,
        row: &InputRow,
        user: [u8; 20],
        dex_count: u64,
        marks: &[[u8; 96]],
        mut destination: Image,
    ) -> Result<PriceRoute, RouteError> {
        if self.asset / 10_000 >= dex_count {
            return Err(RouteError::DexBounds);
        }
        let entry = marks
            .get((self.asset % 10_000) as usize)
            .ok_or(RouteError::MarkBounds)?;
        let mark = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        if row[9] != 2 {
            return Ok(PriceRoute::Trigger { mark });
        }
        let weight = match row[0] {
            0 | 2 => 10,
            1 | 3 => 1,
            4 => {
                destination[..2].copy_from_slice(&0x85u16.to_le_bytes());
                return Ok(PriceRoute::Reject(destination));
            }
            _ => return Err(RouteError::UnknownSelector),
        };
        let check = (self.lots != 0).then_some(PriceCheck {
            upper: self.price.max(mark),
            basis: self.price,
            asset: self.asset,
            lots: self.lots,
            weight,
            user,
        });
        Ok(PriceRoute::Limit {
            reference: mark,
            check,
        })
    }
}

#[test]
fn mark_precedes_selector_and_check() {
    let mut row = [0; 56];
    row[9] = 2;
    row[0] = 4;
    row[16] = 100;
    let order = Converted::scale(&row, 10_000, 0).unwrap();
    let route = |row: &InputRow, count, marks: &[[u8; 96]]| {
        order.price_route(row, [0; 20], count, marks, [0xaa; 112])
    };
    assert_eq!(route(&row, 1, &[]), Err(RouteError::DexBounds));
    assert_eq!(route(&row, 2, &[]), Err(RouteError::MarkBounds));
    let mut error = [0xaa; 112];
    error[..2].copy_from_slice(&[0x85, 0]);
    assert_eq!(route(&row, 2, &[[0; 96]]), Ok(PriceRoute::Reject(error)));
    row[0] = 3;
    assert_eq!(
        route(&row, 2, &[[0; 96]]),
        Ok(PriceRoute::Limit {
            reference: 0,
            check: None
        })
    );
}

/// First tier access after the metadata lookup at 0x3d198f2. For trees
/// the owner supplies the leaf reached by following the first child at
/// each level. For rings the slice spans capacity, including unused rows.
pub enum TierRows<'a> {
    Tree(Option<&'a [u8; 452]>),
    Ring {
        storage: &'a [[u8; 40]],
        head: usize,
        len: usize,
    },
}

impl TierRows<'_> {
    /// Requires valid storage and a head below twice the capacity for
    /// nonempty rings, as in the single subtraction at 0x3d199c2.
    pub fn limit(&self, special_user: bool, weight: u64) -> u64 {
        let first = match self {
            Self::Tree(Some(leaf)) if leaf[450..452] != [0, 0] => leaf[24],
            Self::Ring { storage, head, len } if *len != 0 => {
                let index = head.checked_sub(storage.len()).unwrap_or(*head);
                storage[index][32]
            }
            _ => 0,
        };
        let base: u64 = match first {
            0..=9 => 500_000_000_000,
            10..=19 => 2_000_000_000_000,
            20..=24 => 5_000_000_000_000,
            _ => 30_000_000_000_000,
        };
        let adjusted = if special_user { base * 3 } else { base };
        adjusted.saturating_mul(weight)
    }
}

impl PriceCheck {
    /// 0x5b00f70 writes the reused helper image. The closure binds the
    /// selected market and receives the tagged user, asset and weight.
    /// On failure the caller forwards this entire image.
    pub fn notional(
        &self,
        mut slot: Image,
        limit: impl FnOnce([u8; 21], u64, u64) -> u64,
    ) -> Image {
        let status: u16 =
            if u128::from(self.upper) * u128::from(self.lots) > u128::from(u64::MAX / 10) {
                0x6d
            } else {
                let mut tagged = [1; 21];
                tagged[1..].copy_from_slice(&self.user);
                let cap = limit(tagged, self.asset, self.weight);
                let maximum = cap.min(i64::MAX as u64 - 1);
                if u128::from(self.basis) * u128::from(self.lots) > u128::from(maximum) {
                    slot[8..16].copy_from_slice(&(cap as f64 / 1_000_000.0).to_le_bytes());
                    0x6c
                } else {
                    0x1a2
                }
            };
        slot[..2].copy_from_slice(&status.to_le_bytes());
        slot
    }
}

#[test]
fn limit_route_reuses_client_slot_for_notional() {
    let mut row = [0; 56];
    row[9] = 2;
    row[0] = 1;
    row[16..24].copy_from_slice(&50_000_000_000_100u64.to_le_bytes());
    row[24..32].copy_from_slice(&100_000_000u64.to_le_bytes());
    row[36] = 1;
    row[37..53].fill(7);
    let order = Converted::scale(&row, 0, 0).unwrap();
    let mut slot = [0xdd; 112];
    slot[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    let slot = after_lookup(&row, slot, [0; 112]).unwrap();
    let PriceRoute::Limit {
        check: Some(request),
        ..
    } = order
        .price_route(&row, [5; 20], 1, &[[0; 96]], [0; 112])
        .unwrap()
    else {
        panic!()
    };
    let result = request.notional(slot, |user, asset, weight| {
        assert_eq!(
            (user[0], &user[1..], asset, weight),
            (1, &[5; 20][..], 0, 1)
        );
        TierRows::Tree(None).limit(false, weight)
    });
    let mut expected = slot;
    expected[..2].copy_from_slice(&[0x6c, 0]);
    expected[8..16].copy_from_slice(&500_000f64.to_le_bytes());
    assert_eq!(result, expected);
    let too_large = PriceCheck {
        upper: u64::MAX,
        ..request
    };
    assert_eq!(too_large.notional(slot, |_, _, _| unreachable!())[0], 0x6d);
}

/// The reused lookup slot and caller output have distinct prior contents.
pub struct PriceBuffers {
    pub slot: Image,
    pub destination: Image,
}

impl Converted {
    fn external_asset(&self) -> u32 {
        match self.asset {
            0..=9999 => self.asset as u32,
            10000..=99_899_999 => self.asset as u32 + 100_000,
            _ => u32::MAX,
        }
    }

    // For scale's validated metadata, size_step / 100 = 10^(6-decimals).
    fn on_grid(&self, price: u64) -> bool {
        if price > 1_000_000_000_000_000 {
            return false;
        }
        price.is_multiple_of(self.tick(price))
    }

    fn tick(&self, price: u64) -> u64 {
        let significant = 10u64.pow(price.max(1).ilog10().saturating_sub(4));
        significant.min(self.size_step / 100)
    }

    /// #115 0x517bd5d for scaled, on-grid triggers (at most 10^15).
    /// Select the tick on the rounded product. The subtracting side
    /// advances even when that product already lies on a tick.
    fn trigger_basis(&self, advance: bool, fraction: f64) -> u64 {
        let factor = if advance {
            1.0 - fraction
        } else {
            1.0 + fraction
        };
        let shifted = ((self.trigger_price as f64 * factor).round() as u64).max(1);
        let tick = self.tick(shifted);
        (shifted / tick + u64::from(advance)) * tick
    }

    /// Run both grid gates and the notional check with the market
    /// precision used by scale. The caller supplies the account tier cap.
    pub fn validate_market_prices(
        &self,
        row: &InputRow,
        user: [u8; 20],
        route: PriceRoute,
        buffers: PriceBuffers,
        limit: impl FnOnce([u8; 21], u64, u64) -> u64,
    ) -> Result<(u64, Image), Image> {
        self.validate_prices(
            row,
            user,
            route,
            buffers,
            |_, side, _, fraction| self.trigger_basis(side != 0, fraction),
            limit,
        )
    }

    fn grid_error(&self, mut destination: Image, reason: u64) -> Image {
        destination[..2].copy_from_slice(&0xc8u16.to_le_bytes());
        destination[4..8].copy_from_slice(&self.external_asset().to_le_bytes());
        destination[8..16].copy_from_slice(&((1 << 63) | reason).to_le_bytes());
        destination
    }

    /// Continue a price_route from this same scaled row, user and market.
    /// The adjustment closure represents 0x5a00e70 with market bound.
    /// Success returns the band reference and live slot at 0x517bea6,
    /// before the activation gate. Failure returns the complete output.
    pub fn validate_prices(
        &self,
        row: &InputRow,
        user: [u8; 20],
        route: PriceRoute,
        buffers: PriceBuffers,
        adjust: impl FnOnce(u64, u8, u64, f64) -> u64,
        limit: impl FnOnce([u8; 21], u64, u64) -> u64,
    ) -> Result<(u64, Image), Image> {
        let PriceBuffers {
            mut slot,
            destination,
        } = buffers;
        let (reference, check) = match route {
            PriceRoute::Reject(image) => return Err(image),
            PriceRoute::Limit { reference, check } => (reference, check),
            PriceRoute::Trigger { mark } => {
                if !self.on_grid(self.trigger_price) {
                    return Err(self.grid_error(destination, 9));
                }
                let check = (self.lots != 0).then(|| {
                    let basis = if row[8] & 1 == 0 {
                        self.price
                    } else {
                        self.price
                            .max(adjust(self.asset, row[53] ^ 1, self.trigger_price, 0.1))
                    };
                    PriceCheck {
                        upper: self.price.max(mark).max(self.trigger_price),
                        basis,
                        asset: self.asset,
                        lots: self.lots,
                        weight: 10,
                        user,
                    }
                });
                (self.trigger_price, check)
            }
        };
        if let Some(request) = check {
            slot = request.notional(slot, limit);
            if !successful(&slot) {
                return Err(slot);
            }
        }
        if !self.on_grid(self.price) {
            return Err(self.grid_error(destination, 0));
        }
        Ok((reference, slot))
    }
}

#[test]
fn trigger_grid_precedes_notional_and_limit_grid_follows_it() {
    let mut row = [0; 56];
    row[8] = 1;
    row[16..24].copy_from_slice(&10_000_100u64.to_le_bytes());
    row[24..32].copy_from_slice(&100_000_000u64.to_le_bytes());
    let mut run = |trigger: u64, cap| {
        row[..8].copy_from_slice(&(trigger * 100).to_le_bytes());
        let order = Converted::scale(&row, 10_000, 0).unwrap();
        let destination = [0xaa; 112];
        let route = order
            .price_route(&row, [0; 20], 2, &[[0; 96]], destination)
            .unwrap();
        order
            .validate_prices(
                &row,
                [0; 20],
                route,
                PriceBuffers {
                    slot: [0xbb; 112],
                    destination,
                },
                |_, _, _, _| {
                    assert_eq!(trigger, 100_000);
                    110_000
                },
                |_, _, _| cap,
            )
            .unwrap_err()
    };
    let first = run(100_001, 0);
    assert_eq!(&first[4..8], &110_000u32.to_le_bytes());
    assert_eq!(first[8], 9);
    assert_eq!(run(100_000, 109_999)[..3], [0x6c, 0, 0xbb]);
    assert_eq!(run(100_000, 110_000)[..3], [0xc8, 0, 0xaa]);
}

/// Readable prefix of the state supplied to 0x55ff970. Field units unknown.
pub type ActivationState = [u8; 0x4e10];

/// Continue a successful validate_prices at 0x517bea6. The exception
/// tests the original low byte only for the limit variant. Rejection
/// writes into the final destination, not the live price helper slot.
pub fn check_activation(
    state: &ActivationState,
    row: &InputRow,
    mut destination: Image,
) -> Result<(), Image> {
    let tuple = |i: usize| {
        let word = |j: usize| u32::from_le_bytes(state[j..j + 4].try_into().unwrap());
        (word(i) as i32, word(i + 4), word(i + 8))
    };
    let counter = |i: usize| u64::from_le_bytes(state[i..i + 8].try_into().unwrap());
    let current = counter(0x28);
    if (tuple(0x60) >= tuple(0x4e04) && current >= counter(0x4d98)) || (row[9] == 2 && row[0] == 0)
    {
        return Ok(());
    }
    destination[..2].copy_from_slice(&0x78u16.to_le_bytes());
    destination[2] = u8::from(current >= counter(0x10).saturating_add(5000));
    Err(destination)
}

#[test]
fn activation_exception_is_variant_specific() {
    let mut state = [0; 0x4e10];
    state[0x4e04] = 1;
    let mut row = [0; 56];
    let check = |s: &ActivationState, r: &InputRow| check_activation(s, r, [0xaa; 112]);
    assert_eq!(check(&state, &row).unwrap_err()[..4], [0x78, 0, 0, 0xaa]);
    row[9] = 2;
    assert_eq!(check(&state, &row), Ok(()));
    row[0] = 1;
    state[0x28..0x30].copy_from_slice(&5000u64.to_le_bytes());
    assert_eq!(check(&state, &row).unwrap_err()[..4], [0x78, 0, 1, 0xaa]);
    state[0x60] = 1;
    assert_eq!(check(&state, &row), Ok(()));
}

impl Converted {
    /// Complete validate_prices with the same row, user and destination.
    /// Supply the eight constant rows from 0x421a520 (EXEMPT_KEYS in
    /// node115-spot-price-band). Requires ordinary binary64 rounding.
    pub fn finish_prices(
        &self,
        row: &InputRow,
        user: &[u8; 20],
        state: &ActivationState,
        exempt: &[[u8; 20]; 8],
        prices: Result<(u64, Image), Image>,
        destination: Image,
    ) -> Image {
        let (reference, mut slot) = match prices {
            Ok(values) => values,
            Err(image) => return image,
        };
        if let Err(image) = check_activation(state, row, destination) {
            return image;
        }
        if !exempt.contains(user) {
            let distance = f64::from_le_bytes(state[0x4d90..0x4d98].try_into().unwrap());
            let deviation = self.price as f64 / reference as f64 - 1.0;
            let inside = deviation.abs() < distance;
            let upper =
                distance < 1.0 && deviation > 0.0 && deviation <= 1.0 / (1.0 - distance) - 1.0;
            if !(inside || upper) {
                slot[..2].copy_from_slice(&0x63u16.to_le_bytes());
                slot[8..16].copy_from_slice(&(distance * 100.0).to_le_bytes());
                return slot;
            }
        }
        self.success(row, destination)
    }
}

#[test]
fn band_edges_and_earlier_failure_precedence() {
    let mut row = [0; 56];
    row[9] = 2;
    row[0] = 1;
    row[16..24].copy_from_slice(&10_000u64.to_le_bytes());
    let order = Converted::scale(&row, 7, 0).unwrap();
    let mut state = [0; 0x4e10];
    state[0x4d90..0x4d98].copy_from_slice(&0.5f64.to_le_bytes());
    let finish = |s: &ActivationState, key, prices| {
        order.finish_prices(&row, &[key; 20], s, &[[1; 20]; 8], prices, [22; 112])
    };
    let lower = Ok((200, [37; 112]));
    let mut expected = [37; 112];
    expected[..2].copy_from_slice(&[0x63, 0]);
    expected[8..16].copy_from_slice(&50.0f64.to_le_bytes());
    assert_eq!(finish(&state, 0, lower), expected);
    let success = order.success(&row, [22; 112]);
    assert_eq!(finish(&state, 0, Ok((50, [37; 112]))), success);
    assert_eq!(finish(&state, 1, lower), success);
    state[0x4d98] = 1;
    assert_eq!(finish(&state, 1, lower)[..4], [0x78, 0, 0, 22]);
    assert_eq!(finish(&state, 1, Err([55; 112])), [55; 112]);
}

#[test]
fn trigger_crossing_a_decade_changes_the_tick_before_advancing() {
    let order = Converted {
        asset: 0,
        price: 1,
        trigger_price: 100_000,
        lots: 1,
        size_step: 100_000_000,
    };
    assert_eq!(order.trigger_basis(true, 0.1), 90_001);
    assert_eq!(order.trigger_basis(false, 0.1), 110_000);
    let exact = Converted {
        trigger_price: 200_000,
        ..order
    };
    assert_eq!(exact.trigger_basis(true, 0.1), 180_010);
}

enum NumericFailure {
    Local(ScaleError),
    Trigger,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionError {
    Spot(spot::Bounds),
    DexIdentity,
    InvalidDecimals,
    Route(RouteError),
}

/// Inputs for one resolved asset at the numeric stage of 0x517b760.
/// Supply the corresponding market and mark rows, plus the fixed keys
/// from 0x421a520. Scratch starts after the earlier metadata checks.
pub struct Admission<'a> {
    pub asset: u64,
    pub decimals: u8,
    pub market: Market<'a>,
    pub dex_count: u64,
    pub marks: &'a [[u8; 96]],
    pub state: &'a ActivationState,
    pub exempt: &'a [[u8; 20]; 8],
}

impl Admission<'_> {
    /// Return the consumer's entire image, including ordinary rejections.
    /// Only invalid metadata or unmodelled routes produce an Err.
    pub fn convert_row(
        &self,
        row: &InputRow,
        user: &[u8; 20],
        buffers: PriceBuffers,
        reason_tail: &[u8; 24],
        account: impl FnOnce(&[u8; 20], u64) -> Option<u32>,
        limit: impl FnOnce([u8; 21], u64, u64) -> u64,
    ) -> Result<Image, AdmissionError> {
        let PriceBuffers {
            mut slot,
            mut destination,
        } = buffers;
        let order = match Converted::scale_inner(row, self.asset, self.decimals) {
            Ok(order) => order,
            Err(NumericFailure::Local(ScaleError::InvalidDecimals)) => {
                return Err(AdmissionError::InvalidDecimals)
            }
            Err(NumericFailure::Local(ScaleError::Status(status))) => {
                destination[..2].copy_from_slice(&status.to_le_bytes());
                return Ok(destination);
            }
            Err(NumericFailure::Trigger) => {
                // 0x517bbe7 copies the helper's payload even for status 0x69.
                slot[..2].copy_from_slice(&0x69u16.to_le_bytes());
                return Ok(slot);
            }
        };
        if row[9] != 2 {
            // The overlapping stores at 0x517baa1 and 0x517baa5 leave
            // bytes 9..16 of the helper's quotient in place.
            let quotient = order.trigger_price.to_le_bytes();
            slot[..8].copy_from_slice(&quotient);
            slot[8..16].copy_from_slice(&quotient);
            slot[8] = row[8];
        }
        let lookup = order.lookup(row, user, &self.market, account, reason_tail, slot);
        let slot = match after_lookup(row, lookup, destination) {
            Ok(slot) => slot,
            Err(rejection) => return Ok(rejection),
        };
        let route = order
            .price_route(row, *user, self.dex_count, self.marks, destination)
            .map_err(AdmissionError::Route)?;
        let prices = order.validate_market_prices(
            row,
            *user,
            route,
            PriceBuffers { slot, destination },
            limit,
        );
        Ok(order.finish_prices(row, user, self.state, self.exempt, prices, destination))
    }
}

#[test]
fn price_errors_preserve_the_correct_buffer_before_market_access() {
    let context = Admission {
        asset: 7,
        decimals: 0,
        market: Market {
            halted: &Default::default(),
            users: &Default::default(),
            limit: 0,
            account_word: 0,
            mode: 0,
            default_enabled: 0,
        },
        dex_count: 0,
        marks: &[],
        state: &[0; 0x4e10],
        exempt: &[[0; 20]; 8],
    };
    let run = |price: u64| {
        let mut row = [0; 56];
        row[16..24].copy_from_slice(&price.to_le_bytes());
        context
            .convert_row(
                &row,
                &[3; 20],
                PriceBuffers {
                    slot: [17; 112],
                    destination: [22; 112],
                },
                &[0; 24],
                |_, _| unreachable!(),
                |_, _, _| unreachable!(),
            )
            .unwrap()
    };
    assert_eq!(run(99)[..3], [0x69, 0, 22]);
    assert_eq!(run(100)[..3], [0x69, 0, 17]);
}
