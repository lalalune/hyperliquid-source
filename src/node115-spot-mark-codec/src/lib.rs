#![no_std]

//! Bounded `Spot`/`Mark`/`ExternalPerp` name codec from the node #115 packet.
//!
//! This models exact name visitors and the serializer's observed tag dispatch.
//! It does not model serde errors or vector allocation behavior.

extern crate alloc;

mod entry;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SpotMarkKind {
    Spot,
    Mark,
    ExternalPerp,
}

impl SpotMarkKind {
    pub const ALL: [Self; 3] = [Self::Spot, Self::Mark, Self::ExternalPerp];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Spot => "Spot",
            Self::Mark => "Mark",
            Self::ExternalPerp => "ExternalPerp",
        }
    }

    /// Return the declaration-order tag for this enum variant.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Spot => 0,
            Self::Mark => 1,
            Self::ExternalPerp => 2,
        }
    }

    /// Model the serializer's observed two-compare chain: every byte other
    /// than 0 and 1 selects the `ExternalPerp` arm.
    pub const fn from_serializer_tag(tag: u8) -> Self {
        match tag {
            0 => Self::Spot,
            1 => Self::Mark,
            _ => Self::ExternalPerp,
        }
    }

    /// Decode an exact, case-sensitive wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Spot" => Some(Self::Spot),
            "Mark" => Some(Self::Mark),
            "ExternalPerp" => Some(Self::ExternalPerp),
            _ => None,
        }
    }

    /// Tagged visitor success word observed in the target.
    pub const fn tagged_result_word(self) -> u64 {
        0x09 | ((self.tag() as u64) << 8)
    }

    /// Append the observed MessagePack fixstr bytes.
    pub fn append_msgpack_fixstr(self, output: &mut alloc::vec::Vec<u8>) {
        let bytes = self.name().as_bytes();
        output.push(0xa0 | bytes.len() as u8);
        output.extend_from_slice(bytes);
    }
}

/// Successful MessagePack writes at the three callers in RE-015-spot-mark-callers-115.
/// The outer byte selects the payload interpretation of the following byte.
/// The integer at offset eight is read only for the pair arm.
/// Declaration order encodes #115 tree order. Pair ties compare kind after number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PriceKey {
    UsdtUsdcPx,
    NativePx,
    Pair(u64, SpotMarkKind),
}

impl PriceKey {
    /// Model serializer dispatch, including fallthroughs. This does not validate wire input.
    pub const fn from_serializer_fields(outer: u8, inner: u8, number: u64) -> Self {
        match (outer, inner) {
            (1, tag) => Self::Pair(number, SpotMarkKind::from_serializer_tag(tag)),
            (_, 1) => Self::NativePx,
            _ => Self::UsdtUsdcPx,
        }
    }

    pub fn append_msgpack(self, output: &mut alloc::vec::Vec<u8>) {
        output.extend_from_slice(&[0x81, 0xa1]);
        match self {
            Self::Pair(number, kind) => {
                output.extend_from_slice(&[b'p', 0x92]);
                match number {
                    0..=127 => output.push(number as u8),
                    128..=255 => output.extend_from_slice(&[0xcc, number as u8]),
                    256..=65535 => {
                        output.push(0xcd);
                        output.extend_from_slice(&(number as u16).to_be_bytes());
                    }
                    65536..=0xffff_ffff => {
                        output.push(0xce);
                        output.extend_from_slice(&(number as u32).to_be_bytes());
                    }
                    _ => {
                        output.push(0xcf);
                        output.extend_from_slice(&number.to_be_bytes());
                    }
                }
                kind.append_msgpack_fixstr(output);
            }
            Self::NativePx => output.extend_from_slice(b"s\xa8nativePx"),
            Self::UsdtUsdcPx => output.extend_from_slice(b"s\xaausdtUsdcPx"),
        }
    }
}

/// Shared value in the observed pxdg and mpcg price-key tuples.
/// Times are the UTF-8 results of the target's date/time formatting stage.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PriceErrorDuration<'a> {
    pub err_duration: f64,
    pub first_err_time: Option<&'a str>,
    pub last_err_time: Option<&'a str>,
}

impl PriceErrorDuration<'_> {
    /// Append one [key, value] entry. Named mode applies to the value only.
    /// Returns a length error before writing if a supplied time exceeds str32.
    pub fn append_entry(
        self,
        output: &mut alloc::vec::Vec<u8>,
        key: PriceKey,
        named: bool,
    ) -> Result<(), core::num::TryFromIntError> {
        let times = [self.first_err_time, self.last_err_time];
        for text in times.into_iter().flatten() {
            u32::try_from(text.len())?;
        }

        output.push(0x92);
        key.append_msgpack(output);
        output.push(if named { 0x83 } else { 0x93 });
        if named {
            output.extend_from_slice(b"\xacerr_duration");
        }
        output.push(0xcb);
        output.extend_from_slice(&self.err_duration.to_be_bytes());

        for (label, time) in [b"\xaefirst_err_time".as_slice(), b"\xadlast_err_time"]
            .into_iter()
            .zip(times)
        {
            if named {
                output.extend_from_slice(label);
            }
            let Some(text) = time else {
                output.push(0xc0);
                continue;
            };
            match text.len() {
                n @ 0..=31 => output.push(0xa0 | n as u8),
                n @ 32..=255 => output.extend_from_slice(&[0xd9, n as u8]),
                n @ 256..=65535 => {
                    output.push(0xda);
                    output.extend_from_slice(&(n as u16).to_be_bytes());
                }
                n => {
                    output.push(0xdb);
                    output.extend_from_slice(&(n as u32).to_be_bytes());
                }
            }
            output.extend_from_slice(text.as_bytes());
        }
        Ok(())
    }
}

/// Duration collections reached from the two #115 price fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurationField {
    Pxdg,
    Mpcg,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurationError {
    InvalidRing,
    LengthOverflow,
}

impl DurationField {
    /// Append the field only, without the enclosing object header. Returns
    /// whether the parent should count it. Slots are in physical order, with
    /// initialized placeholders allowed outside the occupied interval.
    pub fn append_ring(
        self,
        output: &mut alloc::vec::Vec<u8>,
        slots: &[(PriceKey, PriceErrorDuration<'_>)],
        head: usize,
        len: usize,
        named: bool,
    ) -> Result<bool, DurationError> {
        if len > slots.len() || head >= slots.len().max(1) {
            return Err(DurationError::InvalidRing);
        }
        let (prefix, tail) = slots.split_at(head);
        self.append_entries(
            output,
            len,
            tail.iter().chain(prefix).take(len).copied(),
            named,
        )
    }

    /// Serialize the alternate tree backing in ascending key order.
    /// As with append_ring, an empty pxdg contributes no field.
    pub fn append_tree(
        self,
        output: &mut alloc::vec::Vec<u8>,
        tree: &alloc::collections::BTreeMap<PriceKey, PriceErrorDuration<'_>>,
        named: bool,
    ) -> Result<bool, DurationError> {
        self.append_entries(
            output,
            tree.len(),
            tree.iter().map(|(&k, &v)| (k, v)),
            named,
        )
    }

    fn append_entries<'a>(
        self,
        output: &mut alloc::vec::Vec<u8>,
        len: usize,
        entries: impl Iterator<Item = (PriceKey, PriceErrorDuration<'a>)>,
        named: bool,
    ) -> Result<bool, DurationError> {
        if len == 0 && self == Self::Pxdg {
            return Ok(false);
        }
        let count = u32::try_from(len).map_err(|_| DurationError::LengthOverflow)?;
        let start = output.len();
        if named {
            output.extend_from_slice(match self {
                Self::Pxdg => b"\xa4pxdg",
                Self::Mpcg => b"\xa4mpcg",
            });
        }
        match count {
            0..=15 => output.push(0x90 | count as u8),
            16..=65535 => {
                output.push(0xdc);
                output.extend_from_slice(&(count as u16).to_be_bytes());
            }
            _ => {
                output.push(0xdd);
                output.extend_from_slice(&count.to_be_bytes());
            }
        }
        for (key, value) in entries {
            if value.append_entry(output, key, named).is_err() {
                output.truncate(start);
                return Err(DurationError::LengthOverflow);
            }
        }
        Ok(true)
    }
}

/// Logical duration storage for the #115 removal and field-write paths.
/// Flat entries must be unique and sorted by PriceKey, including across wrap.
pub enum DurationEntries<'a> {
    Flat(alloc::collections::VecDeque<(PriceKey, PriceErrorDuration<'a>)>),
    Tree(alloc::collections::BTreeMap<PriceKey, PriceErrorDuration<'a>>),
}

impl<'a> DurationEntries<'a> {
    /// The tree conversion test uses the length after lookup, even on a miss.
    pub fn remove(&mut self, key: PriceKey) -> Option<PriceErrorDuration<'a>> {
        match self {
            Self::Flat(rows) => {
                let index = rows.binary_search_by_key(&key, |row| row.0).ok()?;
                rows.remove(index).map(|row| row.1)
            }
            Self::Tree(tree) => {
                let removed = tree.remove(&key);
                if tree.len() < 32 {
                    *self = Self::Flat(core::mem::take(tree).into_iter().collect());
                }
                removed
            }
        }
    }

    /// Append a field in logical order, including after conversion.
    pub fn append_field(
        &self,
        output: &mut alloc::vec::Vec<u8>,
        field: DurationField,
        named: bool,
    ) -> Result<bool, DurationError> {
        match self {
            Self::Tree(tree) => field.append_tree(output, tree, named),
            Self::Flat(rows) => {
                field.append_entries(output, rows.len(), rows.iter().copied(), named)
            }
        }
    }
}


/// Serde-compatible unknown-variant error payload matching node #115 `0x22e2123 -> 0x17fbba0`
/// (`serde::de::Error::unknown_variant` with `.data.rel.ro` slice `0x642d150` of length 3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownVariantError {
    received: alloc::string::String,
}

impl UnknownVariantError {
    pub fn new(received: &str) -> Self {
        Self {
            received: alloc::string::String::from(received),
        }
    }

    pub fn received(&self) -> &str {
        &self.received
    }

    pub const fn expected() -> &'static [&'static str] {
        SpotMarkKind::EXPECTED_VARIANTS
    }
}

impl core::fmt::Display for UnknownVariantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "unknown variant `{}`, expected one of `Spot`, `Mark`, `ExternalPerp`",
            self.received.escape_debug()
        )
    }
}

impl SpotMarkKind {
    /// Exact variant slice table pinned at node #115 `.data.rel.ro` `0x642d150` (len = 3).
    pub const EXPECTED_VARIANTS: &'static [&'static str] = &["Spot", "Mark", "ExternalPerp"];

    /// Exact visitor matching node #115 `0x22e20d0`: returns `Ok(variant)` on the three
    /// canonical spellings and `Err(UnknownVariantError)` matching `serde::de::Error::unknown_variant`
    /// otherwise.
    pub fn visit_str_result(input: &str) -> Result<Self, UnknownVariantError> {
        match input {
            "Spot" => Ok(Self::Spot),
            "Mark" => Ok(Self::Mark),
            "ExternalPerp" => Ok(Self::ExternalPerp),
            other => Err(UnknownVariantError::new(other)),
        }
    }

    /// Encode MessagePack fixstr into `out` performing the exact two-step reserve sequence
    /// (1-byte fixstr marker then UTF-8 payload bytes) matching `#115` `rmp_serde` growth sites.
    pub fn encode_fixstr_into(self, out: &mut alloc::vec::Vec<u8>) {
        let bytes = self.name().as_bytes();
        out.reserve(1);
        out.push(0xa0 | (bytes.len() as u8));
        out.reserve(bytes.len());
        out.extend_from_slice(bytes);
    }
}
