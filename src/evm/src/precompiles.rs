//! Node #115 HyperEVM read precompiles (`0x0800..=0x0814`) and scaled standard
//! Ethereum precompiles (`0x01`, `0x05..=0x0a`).
//!
//! Binary anchors:
//! - Private key dispatcher `0x38be030`, provider constructor `0x38be800`,
//!   enumerator `0x4200a50` (`RE-021-scaled-precompile-route-115`).
//! - All 21 read precompile callbacks (`0x38df640`..`0x38e93e0`) share the exact
//!   preamble `input.len() <= 0x7d0 (2000)` and `gas = 1000 + 33 * (in_len + out_len)`.
//! - Scaled precompile selector `0x46a0eb0` + gas scaler `0x2a6b07d..0x2a6b6e6`.
//! - Activation predicate `0x433dc40` (`tag == 1 && counter + 1 >= threshold`).

use node115_evm_precompile_outcome_names::ReadPrecompileOutcomeName;

/// Maximum admitted input length for all 21 HyperEVM read precompiles (`cmp rcx, 0x7d0`).
pub const READ_PRECOMPILE_MAX_INPUT_LEN: usize = 2000;

/// Base gas charged by all 21 HyperEVM read precompiles (`add ..., 0x3e8`).
pub const READ_PRECOMPILE_BASE_GAS: u64 = 1000;

/// Per-byte gas charged on input + output bytes by all 21 HyperEVM read precompiles
/// (`(len << 5) + len = 33 * len`).
pub const READ_PRECOMPILE_GAS_PER_BYTE: u64 = 33;

/// All 21 HyperEVM read precompile 16-bit address suffixes in the exact order
/// enumerated by `0x4200a50` (indices 6..=26) and dispatched by `0x38be030`.
pub const READ_PRECOMPILE_SUFFIXES: [u16; 21] = [
    0x0800, 0x0813, 0x0801, 0x0802, 0x0803, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a,
    0x080b, 0x080c, 0x080d, 0x080e, 0x080f, 0x0810, 0x0811, 0x0812, 0x0814,
];

/// Seven scaled standard Ethereum precompiles `(last_byte, divisor)` observed in
/// `0x46a0eb0` (`RE-021-scaled-precompile-route-115`).
pub const SCALED_PRECOMPILES: [(u8, u64); 7] = [
    (0x01, 5),  // ecrecover
    (0x05, 10), // modexp
    (0x06, 10), // bn254_add
    (0x07, 10), // bn254_mul
    (0x08, 10), // bn254_pairing
    (0x09, 10), // blake2f
    (0x0a, 40), // kzg_point_evaluation
];

/// Build the 20-byte precompile address `0x0000...{suffix:04x}`.
pub const fn read_precompile_address(suffix: u16) -> [u8; 20] {
    let mut addr = [0u8; 20];
    let hi = (suffix >> 8) as u8;
    let lo = (suffix & 0xff) as u8;
    addr[18] = hi;
    addr[19] = lo;
    addr
}

/// Fixed output length (in bytes) proven directly from the post-output gas
/// immediate (`1000 + 33 * out_len`) of each fixed-size read precompile callback
/// in node #115. Returns `None` for dynamic-length read precompiles.
pub const fn read_precompile_fixed_output_len(suffix: u16) -> Option<usize> {
    match suffix {
        0x0800 | 0x0813 => Some(160), // +0x1888 = 6280 = 1000 + 33*160
        0x0801 | 0x0814 => Some(96),  // +0x1048 = 4168 = 1000 + 33*96
        0x0802 | 0x080e => Some(64),  // +0x0c28 = 3112 = 1000 + 33*64
        0x0803 | 0x0806 | 0x0807 | 0x0808 | 0x0809 | 0x0810 => Some(32), // +0x0808 = 2056
        0x0805 | 0x080f | 0x0811 => Some(128), // +0x1468 = 5224; 0x0811 is a 4-word reply
        0x0812 => Some(256),                  // 8-word reserve reply
        _ => None,
    }
}

/// Phase-1 preflight gas (`1000 + 33 * input_len`), returning `None` if
/// `input_len > 2000` (`cmp rcx, 0x7d0; ja out_of_gas`).
pub const fn read_precompile_preflight_gas(input_len: usize) -> Option<u64> {
    if input_len > READ_PRECOMPILE_MAX_INPUT_LEN {
        return None;
    }
    Some(READ_PRECOMPILE_BASE_GAS + READ_PRECOMPILE_GAS_PER_BYTE * (input_len as u64))
}

/// Phase-2 total gas (`1000 + 33 * (input_len + output_len)`), returning `None`
/// if `input_len > 2000` or arithmetic overflows `u64`.
pub const fn read_precompile_total_gas(input_len: usize, output_len: usize) -> Option<u64> {
    if input_len > READ_PRECOMPILE_MAX_INPUT_LEN {
        return None;
    }
    let Some(total_bytes) = (input_len as u64).checked_add(output_len as u64) else {
        return None;
    };
    let Some(byte_gas) = total_bytes.checked_mul(READ_PRECOMPILE_GAS_PER_BYTE) else {
        return None;
    };
    READ_PRECOMPILE_BASE_GAS.checked_add(byte_gas)
}

/// Outcome of executing a HyperEVM read precompile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadPrecompileOutput {
    Ok { gas_used: u64, bytes: Vec<u8> },
    OutOfGas,
    Error(String),
    UnexpectedError(String),
}

impl ReadPrecompileOutput {
    pub const fn outcome_name(&self) -> ReadPrecompileOutcomeName {
        match self {
            Self::Ok { .. } => ReadPrecompileOutcomeName::Ok,
            Self::OutOfGas => ReadPrecompileOutcomeName::OutOfGas,
            Self::Error(_) => ReadPrecompileOutcomeName::Error,
            Self::UnexpectedError(_) => ReadPrecompileOutcomeName::UnexpectedError,
        }
    }
}

/// Execute read precompile `0x0000...0809` (`L1BlockNumber`, node #115 VA `0x38e3b40`).
///
/// Checks `input.len() <= 2000`, `1000 + 33 * input.len() <= gas_limit`, encodes
/// `l1_block_number` as big-endian 32-byte ABI word (`zero24 || be64`), and checks
/// `1000 + 33 * (input.len() + 32) <= gas_limit` (`+0x808 = 2056`).
pub fn execute_l1_block_number_precompile(
    input: &[u8],
    gas_limit: u64,
    l1_block_number: u64,
) -> ReadPrecompileOutput {
    let Some(preflight) = read_precompile_preflight_gas(input.len()) else {
        return ReadPrecompileOutput::OutOfGas;
    };
    if preflight > gas_limit {
        return ReadPrecompileOutput::OutOfGas;
    }
    let Some(total_gas) = read_precompile_total_gas(input.len(), 32) else {
        return ReadPrecompileOutput::OutOfGas;
    };
    if total_gas > gas_limit {
        return ReadPrecompileOutput::OutOfGas;
    }
    let mut out = vec![0u8; 32];
    out[24..32].copy_from_slice(&l1_block_number.to_be_bytes());
    ReadPrecompileOutput::Ok {
        gas_used: total_gas,
        bytes: out,
    }
}

/// Return the gas divisor for a scaled standard precompile address (`0x46a0eb0`).
pub fn scaled_precompile_divisor(address: &[u8; 20]) -> Option<u64> {
    if address[..19] != [0u8; 19] {
        return None;
    }
    SCALED_PRECOMPILES
        .iter()
        .find_map(|&(last, div)| (last == address[19]).then_some(div))
}

/// Scaled precompile activation rule observed at `0x433dc40` (`0x433de33`, `0x433e5f3`):
/// returns `None` when `counter == u64::MAX`, else `Some(tag == 1 && counter + 1 >= threshold)`.
pub const fn is_scaled_precompile_active(tag: u32, counter: u64, threshold: u64) -> Option<bool> {
    let Some(next) = counter.checked_add(1) else {
        return None;
    };
    Some(tag == 1 && next >= threshold)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScaledPrecompileError {
    NotScaled,
    CallbackError,
}

/// Apply the node #115 scaled precompile gas adapter (`0x2a6b07d..0x2a6b6e6`):
/// passes `gas_limit / divisor` to `callback`, and on success multiplies the
/// returned `gas_used` by `divisor` saturating at `u64::MAX`.
pub fn run_scaled_precompile<T>(
    address: &[u8; 20],
    gas_limit: u64,
    callback: impl FnOnce(u64) -> Result<(u64, T), ()>,
) -> Result<(u64, T), ScaledPrecompileError> {
    let divisor = scaled_precompile_divisor(address).ok_or(ScaledPrecompileError::NotScaled)?;
    let scaled_limit = gas_limit / divisor;
    let (inner_cost, output) = callback(scaled_limit).map_err(|()| ScaledPrecompileError::CallbackError)?;
    let scaled_cost = inner_cost.saturating_mul(divisor);
    Ok((scaled_cost, output))
}

/// Route a HyperEVM read (node #115, 0x38be030). A miss leaves the caller
/// free to try another provider. A disabled read consumes the dispatch and
/// returns OutOfGas without consulting state. The other state-backed reads
/// are supplied by the caller and receive the original input and gas limit.
pub fn dispatch_read_precompile(
    address: &[u8; 20],
    disabled: &std::collections::BTreeSet<[u8; 20]>,
    input: &[u8],
    gas_limit: u64,
    l1_block_number: u64,
    state_read: impl FnOnce(u16, &[u8], u64) -> ReadPrecompileOutput,
) -> Option<ReadPrecompileOutput> {
    let suffix = read_suffix(address)?;
    Some(if disabled.contains(address) {
        ReadPrecompileOutput::OutOfGas
    } else if suffix == 0x0809 {
        execute_l1_block_number_precompile(input, gas_limit, l1_block_number)
    } else {
        state_read(suffix, input, gas_limit)
    })
}

fn read_suffix(address: &[u8; 20]) -> Option<u16> {
    let suffix = u16::from_be_bytes([address[18], address[19]]);
    (address[..18] == [0; 18] && READ_PRECOMPILE_SUFFIXES.contains(&suffix)).then_some(suffix)
}

/// Offline provider result. Missing capture bytes must never trigger another provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotRead {
    Miss,
    Unavailable,
    Output(ReadPrecompileOutput),
}

/// Follow the node #115 dispatcher at 0x38be030 in a contiguous capture.
/// Position reads reach the external provider only for admitted markets.
/// External callbacks receive the original input and gas. They return
/// None if their state is unavailable.
pub fn dispatch_snapshot_read(
    image: &[u8],
    base: u64,
    context: u64,
    address: &[u8; 20],
    input: &[u8],
    gas_limit: u64,
    other: impl FnOnce(u16, &[u8], u64) -> Option<ReadPrecompileOutput>,
) -> SnapshotRead {
    use SnapshotRead::{Miss, Output, Unavailable};
    let Some(suffix) = read_suffix(address) else {
        return Miss;
    };
    let capture = SpotSnapshot {
        image,
        base,
        state: 0,
    };
    match capture.read_disabled(context, address) {
        None => return Unavailable,
        Some(true) => return Output(ReadPrecompileOutput::OutOfGas),
        Some(false) => {}
    }
    let result = match suffix {
        0x0800 | 0x0813 | 0x0806 | 0x0807 => {
            capture.perp_read(context, suffix, input, gas_limit, || {
                other(suffix, input, gas_limit)
            })
        }
        0x0808 => SpotSnapshot::execute_context(image, base, context, input, gas_limit),
        0x0809 => {
            // 0x38e3b9d reads the block only after phase one, even
            // when phase two will reject the output.
            if !read_precompile_preflight_gas(input.len()).is_some_and(|cost| cost <= gas_limit) {
                return Output(ReadPrecompileOutput::OutOfGas);
            }
            capture
                .word(context, 0x30)
                .and_then(|block| capture.word(block, 0x28))
                .map(|number| execute_l1_block_number_precompile(input, gas_limit, number))
        }
        _ => other(suffix, input, gas_limit),
    };
    result.map_or(Unavailable, Output)
}

impl SpotSnapshot<'_> {
    // 0x4716be0 compares the full key inline for a singleton IndexMap.
    // Larger maps and default construction on a miss still need the provider.
    fn position_record(&self, row: u64, address: [u8; 20], asset: u64) -> Option<Option<[u8; 64]>> {
        if self.word(row, 0x70)? != 1 {
            return Some(None);
        }
        let user = self.word(row, 0x68)?;
        if self.read::<20>(user, 0x80)? != address {
            return Some(None);
        }
        if self.word(user, 0)? != 1 << 63 {
            return Some(None);
        }
        // 0x4205210: eleven 64-byte values, eleven u64 keys, then
        // the node length. Only internal nodes have edges.
        let mut node = self.word(user, 8)?;
        if node == 0 {
            return Some(None);
        }
        let mut height = self.word(user, 16)?;
        if height >= 64 {
            return None;
        }
        loop {
            let len = usize::from(u16::from_le_bytes(self.read(node, 0x322)?));
            if len > 11 {
                return None;
            }
            let mut i = 0;
            while i < len {
                match asset.cmp(&self.word(node, 0x2c8 + 8 * i)?) {
                    std::cmp::Ordering::Equal => return Some(Some(self.read(node, i * 64)?)),
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => i += 1,
                }
            }
            if height == 0 {
                return Some(None);
            }
            node = self.word(node, 0x328 + 8 * i)?;
            height -= 1;
        }
    }

    // Position helper 0x38bebf0 and price callbacks 0x38e76f0 and
    // 0x38e8e40 check the same group and market lengths.
    fn perp_read(
        &self,
        context: u64,
        suffix: u16,
        input: &[u8],
        gas_limit: u64,
        position: impl FnOnce() -> Option<ReadPrecompileOutput>,
    ) -> Option<ReadPrecompileOutput> {
        use crate::system::{decode_integer_read, IntegerReadInput};
        use ReadPrecompileOutput::{Error, OutOfGas};

        if !read_precompile_preflight_gas(input.len()).is_some_and(|cost| cost <= gas_limit) {
            return Some(OutOfGas);
        }
        let state = self.word(context, 8)?;
        let (asset, account) = match decode_integer_read(suffix, input) {
            Some(Ok(IntegerReadInput::Index(asset))) => (asset, None),
            Some(Ok(IntegerReadInput::AddressAndValue(address, asset))) => {
                (u32::try_from(asset).ok()?, Some(address))
            }
            _ => return Some(Error("Invalid input".into())),
        };
        let group = u64::from(asset / 10_000);
        let market = u64::from(asset % 10_000);
        let range = || Error(format!("Asset {asset} is out of range."));
        if group >= self.word(state, 0x10)? {
            return Some(range());
        }
        let groups = self.word(state, 8)?;
        if groups == 0 {
            return None;
        }
        let row = groups.checked_add(group * 0x510)?;
        if market >= self.word(row, 0x10)? {
            return Some(range());
        }
        if let Some(address) = account {
            return match self.position_record(row, address, u64::from(asset))? {
                Some(record) => position_output(record, input.len(), gas_limit),
                None => position(),
            };
        }
        // A short parallel vector reaches a native bounds panic, not
        // the ordinary range error. Reject this inconsistent capture.
        if market >= self.word(row, 0x158)? {
            return None;
        }
        let prices = self.word(row, 0x150)?;
        let lane = if suffix == 0x0806 { 0x20 } else { 0 };
        let value = self.word(prices, market as usize * 96 + lane)?;
        Some(spot_output(input.len(), gas_limit, value))
    }

    // 0x38be398 borrows the disabled set from the provider context.
    fn read_disabled(&self, context: u64, address: &[u8; 20]) -> Option<bool> {
        self.base
            .checked_add(self.image.len().checked_sub(1)? as u64)?;
        let set = self.word(context, 0x38)?;
        let mut node = self.word(set, 0)?;
        if node == 0 {
            return Some(false);
        }
        let mut height = self.word(set, 8)?;
        if height >= 64 {
            return None;
        }
        loop {
            let count = usize::from(u16::from_le_bytes(self.read(node, 0xe6)?));
            if count > 11 {
                return None;
            }
            let mut edge = 0;
            while edge < count {
                match address.cmp(&self.read(node, 8 + edge * 20)?) {
                    std::cmp::Ordering::Equal => return Some(true),
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => edge += 1,
                }
            }
            if height == 0 {
                return Some(false);
            }
            node = self.word(node, 0xe8 + 8 * edge)?;
            height -= 1;
        }
    }
}

/// Logical views of the tables used by 0x46aa570 and 0x3c087b0. Keys and
/// indices are native-width. Callers supply a consistent state snapshot.
pub struct SpotReadState<'a> {
    pub spot_tokens: &'a [u64],
    pub token_spots: &'a [Vec<usize>],
    pub pairs: &'a std::collections::BTreeMap<u64, [u64; 2]>,
    pub token_pairs: &'a std::collections::BTreeMap<u64, u64>,
}

impl SpotReadState<'_> {
    fn encoded_spot(&self, encoded: u32) -> Option<usize> {
        const BASE: u64 = 100_000_000;
        let offset = u64::from(encoded) - BASE;
        let token = self.pairs.get(&(offset / 10))?[(offset % 10) as usize];
        let &[spot] = self.token_spots.get(token as usize)?.as_slice() else {
            return None;
        };
        let stored = *self.spot_tokens.get(spot)?;
        (spot_identity(self, spot, stored)? == u64::from(encoded)).then_some(spot)
    }
}

// 0x46aac75 uses the raw index for every reverse status >= 2.
fn spot_identity(rows: &dyn PriceRows, spot: usize, stored: u64) -> Option<u64> {
    let Some(pair) = rows.reverse(stored)? else {
        return Some(spot as u64);
    };
    let side = rows
        .members(pair)?
        .and_then(|members| members.iter().position(|&t| t == stored));
    Some(match side {
        Some(side) => 100_000_000u64
            .saturating_add(pair.saturating_mul(10))
            .saturating_add(side as u64),
        None => spot as u64,
    })
}

/// Read 0x0808 (0x38e35f0). The caller supplies the book value returned by
/// 0x3c11570. It is read after admission and before the output gas check.
pub fn execute_spot_read_precompile(
    input: &[u8],
    gas_limit: u64,
    state: &SpotReadState<'_>,
    book_value: impl FnOnce(usize) -> u64,
) -> ReadPrecompileOutput {
    let asset = match spot_asset(input, gas_limit) {
        Ok(asset) => asset,
        Err(output) => return output,
    };
    let spot = match state.resolve_asset(asset) {
        Ok(spot) => spot,
        Err(output) => return output,
    };
    spot_output(input.len(), gas_limit, book_value(spot))
}

fn spot_range_error(asset: u32) -> ReadPrecompileOutput {
    ReadPrecompileOutput::Error(format!("Spot asset {asset} is out of range."))
}

fn spot_asset(input: &[u8], gas_limit: u64) -> Result<u32, ReadPrecompileOutput> {
    use crate::system::{decode_integer_read, IntegerReadInput};
    use ReadPrecompileOutput::{Error, OutOfGas};

    if !matches!(read_precompile_preflight_gas(input.len()), Some(cost) if cost <= gas_limit) {
        return Err(OutOfGas);
    }
    let Some(Ok(IntegerReadInput::Index(asset))) = decode_integer_read(0x0808, input) else {
        return Err(Error("Invalid input".into()));
    };
    if asset < 10_000 || (asset >= 100_000_000 && asset % 10 < 2) {
        Ok(asset)
    } else {
        Err(spot_range_error(asset))
    }
}

impl SpotReadState<'_> {
    fn resolve_asset(&self, asset: u32) -> Result<usize, ReadPrecompileOutput> {
        if asset < 10_000 {
            let index = asset as usize;
            return (index < self.spot_tokens.len())
                .then_some(index)
                .ok_or_else(|| spot_range_error(asset));
        }
        self.encoded_spot(asset)
            .ok_or_else(|| ReadPrecompileOutput::Error("Invalid spot".into()))
    }
}

// 0x38bede0 projects the native record before both callbacks ABI-encode it.
fn position_output(record: [u8; 64], len: usize, gas_limit: u64) -> Option<ReadPrecompileOutput> {
    let tag = record[0];
    if tag > 1 {
        return None;
    }
    let gas_used = read_precompile_total_gas(len, 160)?;
    if gas_limit < gas_used {
        return Some(ReadPrecompileOutput::OutOfGas);
    }
    let mut bytes = vec![0; 160];
    let mut write_signed = |start: usize, offset: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&record[offset..offset + 8]);
        let value = i64::from_le_bytes(word);
        if value < 0 {
            bytes[start..start + 24].fill(0xff);
        }
        bytes[start + 24..start + 32].copy_from_slice(&value.to_be_bytes());
    };
    write_signed(0, 16);
    if tag != 0 {
        write_signed(64, 8);
    }
    bytes[56..64].copy_from_slice(&record[48..56]);
    bytes[56..64].reverse();
    bytes[124..128].copy_from_slice(&record[4..8]);
    bytes[124..128].reverse();
    bytes[159] = tag;
    Some(ReadPrecompileOutput::Ok { gas_used, bytes })
}

fn spot_output(len: usize, gas_limit: u64, value: u64) -> ReadPrecompileOutput {
    use ReadPrecompileOutput::OutOfGas;
    let Some(gas_used) = read_precompile_total_gas(len, 32) else {
        return OutOfGas;
    };
    if gas_used > gas_limit {
        return OutOfGas;
    }
    let mut bytes = vec![0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    ReadPrecompileOutput::Ok { gas_used, bytes }
}

/// Logical inputs to the book fallback at 0x3c1184d. The signed keys
/// are the first levels in native iteration order, zero for absent sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotBook {
    pub first_levels: [i64; 2],
    pub last_price: u64,
}

impl SpotBook {
    /// 0x38d2790 includes the stored price even when it is zero.
    pub fn fallback_price(self) -> u64 {
        let [a, b] = self.first_levels.map(i64::unsigned_abs);
        let last = self.last_price;
        let median = match (a, b) {
            (0, 0) => last,
            (0, price) | (price, 0) => price.midpoint(last),
            _ => last.clamp(a.min(b), a.max(b)),
        };
        if median == 0 {
            last
        } else {
            median
        }
    }
}

impl SpotBook {
    /// Read the fallback inputs from a contiguous Linux x86-64 snapshot.
    /// `base` is the address of byte zero and `books` is the vector address
    /// passed in rdx at 0x38e387a. Only the first level of each side is read.
    /// Missing bytes or inconsistent traversed fields give None.
    pub fn from_snapshot(image: &[u8], base: u64, books: u64, spot: usize) -> Option<Self> {
        base.checked_add(image.len().checked_sub(1)? as u64)?;
        let vector = SnapshotBooks { image, base, books };
        // This public decoder still requires a complete record.
        image.get(vector.offset(spot)?..)?.get(..0x120)?;
        vector.book(spot)
    }
}

struct SnapshotBooks<'a> {
    image: &'a [u8],
    base: u64,
    books: u64,
}

impl SnapshotBooks<'_> {
    fn word(&self, at: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            self.image.get(at..)?.get(..8)?.try_into().ok()?,
        ))
    }

    fn offset(&self, spot: usize) -> Option<usize> {
        let vector = usize::try_from(self.books.checked_sub(self.base)?).ok()?;
        self.image.get(vector..)?.get(..24)?;
        if spot >= self.word(vector + 16)? as usize {
            return None;
        }
        let data = self.word(vector + 8)?;
        if data == 0 {
            return None;
        }
        usize::try_from(data.checked_sub(self.base)?)
            .ok()?
            .checked_add(spot.checked_mul(0x120)?)
    }

    fn last(&self, spot: usize) -> Option<u64> {
        self.word(self.offset(spot)?.checked_add(0x108)?)
    }

    fn levels(&self, spot: usize) -> Option<[i64; 2]> {
        let book = self.offset(spot)?;
        self.image.get(book..)?.get(..0xe0)?;
        let offset = |ptr: u64| usize::try_from(ptr.checked_sub(self.base)?).ok();
        let bytes = |at: usize, len: usize| self.image.get(at..at.checked_add(len)?);
        let word = |at| self.word(at);
        let first = |side: usize| -> Option<i64> {
            let capacity = word(side)?;
            let ptr = word(side + 8)?;
            let position = word(side + 16)?;
            // Both tree constructors load height even for a null root,
            // but skip length (0x469f4be, 0x469f5fe). The iterator then
            // returns null at 0x37c5e13 without touching a node.
            if capacity == 1 << 63 && ptr == 0 {
                return Some(0);
            }
            let count = word(side + 24)?;
            if count == 0 {
                return Some(0);
            }
            if ptr == 0 {
                return None;
            }
            let mut at = offset(ptr)?;
            if capacity == 1 << 63 {
                // The initial B-tree step follows the left edge at each height.
                // A nonempty valid tree has at least 2^(height+1)-1 keys.
                if position >= 64 || count < (u64::MAX >> (63 - position)) {
                    return None;
                }
                for _ in 0..position {
                    let child = word(at.checked_add(0x5e8)?)?;
                    if child == 0 {
                        return None;
                    }
                    at = offset(child)?;
                }
                let keys = u16::from_le_bytes(bytes(at.checked_add(0x5e2)?, 2)?.try_into().ok()?);
                if !(1..=11).contains(&keys) || u64::from(keys) > count {
                    return None;
                }
                at = at.checked_add(0x588)?;
            } else {
                if count > capacity || position >= capacity {
                    return None;
                }
                at = at.checked_add((position as usize).checked_mul(0x88)?)?;
            }
            Some(word(at)? as i64)
        };
        Some([first(book + 0xa8)?, first(book + 0xc8)?])
    }

    fn book(&self, spot: usize) -> Option<SpotBook> {
        Some(SpotBook {
            first_levels: self.levels(spot)?,
            last_price: self.last(spot)?,
        })
    }
}

impl SpotReadState<'_> {
    /// Convert a price into the other spot's units (0x3c06980).
    /// Errors retain the native low byte when the result price is zero.
    /// None denotes invalid snapshot indices that would hit native bounds checks.
    pub fn complement_price(&self, spot: usize, price: u64) -> Option<Result<(usize, u64), u8>> {
        self.pricing().complement_price(spot, price)
    }

    fn pricing(&self) -> SpotPricing<'_> {
        SpotPricing { rows: self }
    }
}

// A missing row is an adapter failure. A readable non-singleton is a
// native pricing failure and permits fallback to the local book.
trait PriceRows {
    fn members(&self, pair: u64) -> Option<Option<[u64; 2]>>;
    fn reverse(&self, token: u64) -> Option<Option<u64>>;
    fn token_at(&self, spot: usize) -> Option<u64>;
    fn singleton(&self, token: u64) -> Option<Option<usize>>;
}

impl PriceRows for SpotReadState<'_> {
    fn members(&self, pair: u64) -> Option<Option<[u64; 2]>> {
        Some(self.pairs.get(&pair).copied())
    }

    fn reverse(&self, token: u64) -> Option<Option<u64>> {
        Some(self.token_pairs.get(&token).copied())
    }

    fn token_at(&self, spot: usize) -> Option<u64> {
        self.spot_tokens.get(spot).copied()
    }

    fn singleton(&self, token: u64) -> Option<Option<usize>> {
        Some(match self.token_spots.get(token as usize)?.as_slice() {
            &[spot] => Some(spot),
            _ => None,
        })
    }
}

struct SpotPricing<'a> {
    rows: &'a dyn PriceRows,
}

impl SpotPricing<'_> {
    fn complement_price(&self, spot: usize, price: u64) -> Option<Result<(usize, u64), u8>> {
        let token = self.rows.token_at(spot)?;
        let Some(pair) = self.rows.reverse(token)? else {
            return Some(Err(3));
        };
        let Some([a, b]) = self.rows.members(pair)? else {
            return Some(Err(4));
        };
        // The first member wins whenever it differs, even for a stale reverse map.
        let other = if a != token {
            a
        } else if b != token {
            b
        } else {
            return Some(Err(1));
        };
        let Some(index) = self.rows.singleton(other)? else {
            return Some(Err(0));
        };
        Some(match 100_000_000u64.checked_sub(price) {
            None => Err(8),
            Some(0) => Err(9),
            Some(value) => Ok((index, value)),
        })
    }
}

impl SpotReadState<'_> {
    /// Price callback for execute_spot_read_precompile (0x3c11570).
    /// Supply the tokens in the set at state+0x210 and valid decoded books.
    /// A missing requested spot or book yields None. Native pair errors use local pricing.
    pub fn spot_price(
        &self,
        spot: usize,
        books: &[SpotBook],
        local_only: &std::collections::BTreeSet<u64>,
    ) -> Option<u64> {
        let token = self.spot_tokens.get(spot)?;
        self.price_for_route(spot, books, token, local_only.contains(token))
    }

    fn price_for_route(
        &self,
        spot: usize,
        books: &[SpotBook],
        token: &u64,
        excluded: bool,
    ) -> Option<u64> {
        let local = *books.get(spot)?;
        if !excluded {
            if let Ok(price) = self.pricing().paired_price(
                spot,
                token,
                |i| Some(books.get(i)?.first_levels),
                |i| Some(books.get(i)?.last_price),
            ) {
                return Some(price);
            }
        }
        Some(local.fallback_price())
    }
}

enum PriceFailure {
    Local,
    Unavailable,
}

impl SpotPricing<'_> {
    fn paired_price(
        &self,
        spot: usize,
        token: &u64,
        get_levels: impl Fn(usize) -> Option<[i64; 2]>,
        get_last: impl Fn(usize) -> Option<u64>,
    ) -> Result<u64, PriceFailure> {
        use PriceFailure::{Local, Unavailable};
        let id = self.rows.reverse(*token).ok_or(Unavailable)?.ok_or(Local)?;
        let pair = self.rows.members(id).ok_or(Unavailable)?.ok_or(Local)?;
        // 0x469f430 returns a native error separately from unreadable
        // snapshot bytes. Both members run before 0x3c4ab4b selects an error.
        let [first, second] = pair.map(|id| {
            let Some(index) = self.rows.singleton(id)? else {
                return Some(Err(0));
            };
            let mut sides = get_levels(index)?.map(i64::unsigned_abs);
            if index != spot {
                // 0x469f757 and 0x469f789 convert in input order. The
                // first error wins, and successful outputs exchange sides.
                let [bid, ask] = sides.map(|value| {
                    if value == 0 {
                        Some(Ok(0))
                    } else {
                        Some(self.complement_price(index, value)?.map(|(_, p)| p))
                    }
                });
                match (bid?, ask?) {
                    (Ok(b), Ok(a)) => sides = [a, b],
                    (Err(code), _) | (_, Err(code)) => return Some(Err(code)),
                }
            }
            Some(Ok((index, sides)))
        });
        let [first, second] = [first.ok_or(Unavailable)?, second.ok_or(Unavailable)?];
        let entries = [first.map_err(|_| Local)?, second.map_err(|_| Local)?];
        // 0x3c05b2b..0x3c05b39 rejects a stale pair before 0x46deb90
        // can attempt a stored-price conversion, even for a zero price.
        if !entries.iter().any(|entry| entry.0 == spot) {
            return Err(Local);
        }
        let mut levels = [0; 2];
        let mut stored = [0; 2];
        for (i, (index, sides)) in entries.into_iter().enumerate() {
            let last = get_last(index).ok_or(Unavailable)?;
            stored[i] = if index == spot {
                last
            } else {
                self.complement_price(index, last)
                    .ok_or(Unavailable)?
                    .map_err(|_| Local)?
                    .1
            };
            levels[0] = levels[0].max(sides[0]);
            if sides[1] != 0 && (levels[1] == 0 || sides[1] < levels[1]) {
                levels[1] = sides[1];
            }
        }
        if stored[0] == 0 {
            return Err(Local);
        }
        let mut values = [0; 6];
        values[..2].copy_from_slice(&stored);
        let mut count = 2;
        for value in levels {
            if value != 0 {
                values[count..count + 2].fill(value);
                count += 2;
            }
        }
        values[..count].sort_unstable();
        let mid = count / 2;
        let price = values[mid - 1].midpoint(values[mid]);
        (price != 0).then_some(price).ok_or(Local)
    }
}

/// A contiguous offline image with the state pointer passed to 0x3c11570.
/// Addresses inside the image are original virtual addresses.
#[derive(Clone, Copy)]
pub struct SpotSnapshot<'a> {
    pub image: &'a [u8],
    pub base: u64,
    pub state: u64,
}

impl PriceRows for SpotSnapshot<'_> {
    fn members(&self, pair: u64) -> Option<Option<[u64; 2]>> {
        let Some(row) = self.indexed_row(0xf0, pair, 160, 0x98)? else {
            return Some(None);
        };
        Some(Some([self.word(row, 0x18)?, self.word(row, 0x38)?]))
    }

    fn reverse(&self, token: u64) -> Option<Option<u64>> {
        let Some(row) = self.indexed_row(0x60, token, 24, 8)? else {
            return Some(None);
        };
        Some(Some(self.word(row, 16)?))
    }

    fn token_at(&self, spot: usize) -> Option<u64> {
        if spot as u64 >= self.word(self.state, 0x20)? {
            return None;
        }
        self.word(self.word(self.state, 0x18)?, spot.checked_mul(32)?)
    }

    fn singleton(&self, token: u64) -> Option<Option<usize>> {
        let count = self.word(self.state, 0x38)?;
        if token >= count {
            return None;
        }
        let tokens = self.word(self.state, 0x30)?;
        let row = (token as usize).checked_mul(0x158)?;
        if self.word(tokens, row.checked_add(0x60)?)? != 1 {
            return Some(None);
        }
        let data = self.word(tokens, row.checked_add(0x58)?)?;
        Some(Some(usize::try_from(self.word(data, 0)?).ok()?))
    }
}

impl SpotSnapshot<'_> {
    fn read<const N: usize>(&self, address: u64, field: usize) -> Option<[u8; N]> {
        if address == 0 {
            return None;
        }
        let offset = usize::try_from(address.checked_sub(self.base)?)
            .ok()?
            .checked_add(field)?;
        self.image.get(offset..)?.get(..N)?.try_into().ok()
    }

    fn word(&self, address: u64, field: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.read(address, field)?))
    }

    /// Return the token and whether it bypasses paired pricing. Read only
    /// the selected path. Invalid metadata or unavailable bytes yield None.
    pub fn pricing_route(&self, spot: usize) -> Option<(u64, bool)> {
        let token = self.token_at(spot)?;
        let mut node = self.word(self.state, 0x210)?;
        if node == 0 {
            return Some((token, false));
        }
        let mut height = self.word(self.state, 0x218)?;
        // Even binary branching exhausts the address space at height 64.
        if height >= 64 {
            return None;
        }
        loop {
            let count = u16::from_le_bytes(self.read(node, 0x62)?) as usize;
            if count > 11 {
                return None;
            }
            let mut edge = 0;
            while edge < count {
                match token.cmp(&self.word(node, 8 + edge * 8)?) {
                    std::cmp::Ordering::Equal => return Some((token, true)),
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => edge += 1,
                }
            }
            if height == 0 {
                return Some((token, false));
            }
            node = self.word(node, 0x68 + edge * 8)?;
            height -= 1;
        }
    }
}

impl SpotReadState<'_> {
    /// Use the captured exclusion tree with already decoded books and maps.
    pub fn snapshot_price(
        &self,
        spot: usize,
        books: &[SpotBook],
        snapshot: SpotSnapshot<'_>,
    ) -> Option<u64> {
        let (token, excluded) = snapshot.pricing_route(spot)?;
        if self.spot_tokens.get(spot)? != &token {
            return None;
        }
        self.price_for_route(spot, books, &token, excluded)
    }
}

// 0x47172c0 writes one little-endian word, then finalizes SipHash-1-3.
fn spot_hash(k0: u64, k1: u64, key: u64) -> u64 {
    fn round([a, b, c, d]: &mut [u64; 4]) {
        *a = a.wrapping_add(*b);
        *c = c.wrapping_add(*d);
        *b = b.rotate_left(13) ^ *a;
        *d = d.rotate_left(16) ^ *c;
        *a = a.rotate_left(32).wrapping_add(*d);
        *c = c.wrapping_add(*b);
        *b = b.rotate_left(17) ^ *c;
        *d = d.rotate_left(21) ^ *a;
        *c = c.rotate_left(32);
    }
    let mut v = [
        k0 ^ 0x736f6d6570736575,
        k1 ^ 0x646f72616e646f6d,
        k0 ^ 0x6c7967656e657261,
        k1 ^ 0x7465646279746573,
    ];
    for block in [key, 8 << 56] {
        v[3] ^= block;
        round(&mut v);
        v[0] ^= block;
    }
    v[2] ^= 255;
    for _ in 0..3 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

impl SpotSnapshot<'_> {
    // The caller handles zero and one row without reading control bytes.
    // Outer None means unavailable or malformed, inner None a native miss.
    fn indexed_row(
        &self,
        field: usize,
        key: u64,
        stride: u64,
        key_offset: usize,
    ) -> Option<Option<u64>> {
        let count = self.word(self.state, field + 8)?;
        if count == 0 {
            return Some(None);
        }
        let rows = self.word(self.state, field)?;
        let matches = |index: u64| {
            if index >= count || rows == 0 {
                return None;
            }
            let row = rows.checked_add(index.checked_mul(stride)?)?;
            Some((self.word(row, key_offset)? == key).then_some(row))
        };
        if count == 1 {
            return matches(0);
        }
        let ctrl = self.word(self.state, field + 16)?;
        let mask = self.word(self.state, field + 24)?;
        if ctrl == 0 && mask == 0 {
            // Legacy dense-only projections omit both index fields.
            let mut found = None;
            let mut keys = std::collections::BTreeSet::new();
            for i in self.records(field, stride as usize)? {
                let row = rows.checked_add(i as u64 * stride)?;
                let id = self.word(row, key_offset)?;
                if !keys.insert(id) {
                    return None;
                }
                if id == key {
                    found = Some(row);
                }
            }
            return Some(found);
        }
        let capacity = mask.checked_add(1)?;
        if ctrl == 0 || capacity < 4 || !capacity.is_power_of_two() {
            return None;
        }
        let hash = spot_hash(
            self.word(self.state, field + 48)?,
            self.word(self.state, field + 56)?,
            key,
        );
        let tag = (hash >> 57) as u8;
        let mut start = hash & mask;
        // Triangular offsets visit each group once in a power-of-two table.
        // A corrupt image without an empty lane must not spin indefinitely.
        for step in 1..=capacity.div_ceil(16) {
            let group = self.read::<16>(ctrl, start as usize)?;
            for (lane, byte) in group.into_iter().enumerate() {
                if byte == tag {
                    let bucket = start.checked_add(lane as u64)? & mask;
                    let slot = ctrl.checked_sub((bucket + 1).checked_mul(8)?)?;
                    if let Some(row) = matches(self.word(slot, 0)?)? {
                        return Some(Some(row));
                    }
                }
            }
            if group.contains(&255) {
                return Some(None);
            }
            start = start.checked_add(step.checked_mul(16)?)? & mask;
        }
        None
    }

    fn records(&self, field: usize, stride: usize) -> Option<std::ops::Range<usize>> {
        let count = usize::try_from(self.word(self.state, field + 8)?).ok()?;
        let bytes = count.checked_mul(stride)?;
        if bytes > self.image.len() {
            return None;
        }
        Some(0..count)
    }

    /// Execute 0x0808 with decoded books. Direct exclusion hits need no maps.
    /// Reverse and pair indices are probed when present. Only singleton
    /// token memberships are observable here. Missing selected rows or books
    /// yield None, while readable non-singletons allow local pricing.
    pub fn execute(
        &self,
        input: &[u8],
        gas_limit: u64,
        books: &[SpotBook],
    ) -> Option<ReadPrecompileOutput> {
        let asset = match spot_asset(input, gas_limit) {
            Ok(asset) => asset,
            Err(output) => return Some(output),
        };
        self.execute_with_price(asset, input.len(), gas_limit, |spot, paired| match paired {
            Some((state, token)) => {
                let local = books.get(spot)?;
                match state.paired_price(
                    spot,
                    &token,
                    |i| Some(books.get(i)?.first_levels),
                    |i| Some(books.get(i)?.last_price),
                ) {
                    Ok(price) => Some(price),
                    Err(PriceFailure::Local) => Some(local.fallback_price()),
                    Err(PriceFailure::Unavailable) => None,
                }
            }
            None => Some(books.get(spot)?.fallback_price()),
        })
    }

    /// Follow the second argument of 0x38e35f0 in a contiguous image.
    /// A missing book on a traversed path is an incomplete snapshot, even
    /// when a local price could otherwise be returned.
    pub fn execute_context(
        image: &[u8],
        base: u64,
        context: u64,
        input: &[u8],
        gas_limit: u64,
    ) -> Option<ReadPrecompileOutput> {
        let asset = match spot_asset(input, gas_limit) {
            Ok(asset) => asset,
            Err(output) => return Some(output),
        };
        base.checked_add(image.len().checked_sub(1)? as u64)?;
        let mut snapshot = SpotSnapshot {
            image,
            base,
            state: 0,
        };
        snapshot.state = snapshot.word(context, 0x10)?;
        snapshot.execute_with_price(asset, input.len(), gas_limit, |spot, paired| {
            let books = snapshot.word(context, 0x28)?;
            if books == 0 {
                return None;
            }
            let vector = SnapshotBooks { image, base, books };
            if let Some((state, token)) = paired {
                match state.paired_price(spot, &token, |i| vector.levels(i), |i| vector.last(i)) {
                    Ok(price) => return Some(price),
                    Err(PriceFailure::Unavailable) => return None,
                    Err(PriceFailure::Local) => {}
                }
            }
            Some(vector.book(spot)?.fallback_price())
        })
    }

    fn execute_with_price(
        &self,
        asset: u32,
        len: usize,
        gas_limit: u64,
        price: impl FnOnce(usize, Option<(&SpotPricing<'_>, u64)>) -> Option<u64>,
    ) -> Option<ReadPrecompileOutput> {
        // 0x38e3802 needs only the count to reject a direct index.
        let direct_token = if asset < 10_000 {
            if u64::from(asset) >= self.word(self.state, 0x20)? {
                return Some(spot_range_error(asset));
            }
            let spot = asset as usize;
            let (token, excluded) = self.pricing_route(spot)?;
            // Equality at 0x3c115f3 goes straight to the local book.
            if excluded {
                return Some(spot_output(len, gas_limit, price(spot, None)?));
            }
            Some(token)
        } else {
            None
        };
        // Direct pricing starts with a token, encoded resolution with a pair.
        // An absent reverse key permits fallback. Missing probe bytes do not.
        let (spot, token) = if let Some(token) = direct_token {
            let Some(pair) = self.reverse(token)? else {
                return Some(spot_output(len, gas_limit, price(asset as usize, None)?));
            };
            if self.members(pair)?.is_none() {
                return Some(spot_output(len, gas_limit, price(asset as usize, None)?));
            }
            (asset as usize, token)
        } else {
            let key = u64::from(asset - 100_000_000) / 10;
            // 0x46aa709 clears the success bit before reverse resolution.
            let Some(members) = self.members(key)? else {
                return Some(ReadPrecompileOutput::Error("Invalid spot".into()));
            };
            // Admission limits the side to 0 or 1. The bounds failure at
            // 0x46aa6dc is distinct from a non-singleton at 0x46aa6f2.
            let token = members[(asset % 10) as usize];
            let Some(spot) = self.singleton(token)? else {
                return Some(ReadPrecompileOutput::Error("Invalid spot".into()));
            };
            let stored = self.token_at(spot)?;
            if spot_identity(self, spot, stored)? != u64::from(asset) {
                return Some(ReadPrecompileOutput::Error("Invalid spot".into()));
            }
            if self.pricing_route(spot)?.1 {
                return Some(spot_output(len, gas_limit, price(spot, None)?));
            }
            (spot, stored)
        };

        // Reject an impossible native slice size without requiring the
        // entire slice to be present in this capture.
        self.word(self.state, 0x38)?.checked_mul(0x158)?;
        let state = SpotPricing { rows: self };
        Some(spot_output(
            len,
            gas_limit,
            price(spot, Some((&state, token)))?,
        ))
    }
}
