//! POSIX recurrence and timezone text parsing without filesystem or locale state.

const DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleDay {
    JulianSkippingLeap(u16),
    JulianZeroBased(u16),
    /// Sunday is zero; week five means the last occurrence in the month.
    MonthWeekday {
        month: u8,
        week: u8,
        weekday: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub day: RuleDay,
    /// Civil seconds relative to rule midnight; may be negative or exceed one day.
    pub seconds: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalOffset {
    Gap,
    Unique(i32),
    /// Ordered by offset, from lower to higher.
    Fold {
        lower: i32,
        higher: i32,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct RecurringOffset {
    standard: i32,
    daylight: i32,
    start: Transition,
    end: Transition,
}

fn leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn months(year: i32) -> [i64; 12] {
    [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

fn january_first(year: i32) -> i64 {
    let before = i64::from(year) - 1;
    365 * before + before.div_euclid(4) - before.div_euclid(100) + before.div_euclid(400) - 719_162
}

fn calendar_year(seconds: i64) -> Option<i32> {
    let ce_days = i32::try_from(seconds.div_euclid(DAY) + 719_163).ok()?;
    let date = node115_daycount_date::node115_date_from_ce_days(ce_days);
    (date != 0).then_some((date as i32) >> 13)
}

impl RuleDay {
    fn valid(self) -> bool {
        match self {
            Self::JulianSkippingLeap(n) => (1..=365).contains(&n),
            Self::JulianZeroBased(n) => n <= 365,
            Self::MonthWeekday {
                month,
                week,
                weekday,
            } => (1..=12).contains(&month) && (1..=5).contains(&week) && weekday <= 6,
        }
    }

    /// Zero-based ordinal and nominal month index. A nonleap ordinal 365 rolls
    /// into next January when projected to seconds, but has nominal month December.
    fn date(self, year: i32) -> (i64, usize) {
        let lengths = months(year);
        let ordinal = match self {
            Self::JulianSkippingLeap(n) => i64::from(n - 1) + i64::from(n >= 60 && leap(year)),
            Self::JulianZeroBased(n) => i64::from(n),
            Self::MonthWeekday {
                month,
                week,
                weekday,
            } => {
                let index = usize::from(month - 1);
                let prior_days = lengths[..index].iter().sum::<i64>();
                let first = (january_first(year) + prior_days + 4).rem_euclid(7);
                let mut day = (i64::from(weekday) - first).rem_euclid(7) + 7 * i64::from(week - 1);
                if day >= lengths[index] {
                    day -= 7;
                }
                return (prior_days + day, index);
            }
        };
        let mut cumulative = 0;
        for (i, length) in lengths.into_iter().enumerate() {
            cumulative += length;
            if ordinal < cumulative {
                return (ordinal, i);
            }
        }
        (ordinal, 11)
    }
}

impl Transition {
    fn valid(self) -> bool {
        self.day.valid() && i64::from(self.seconds).abs() < 7 * DAY
    }

    fn civil(self, year: i32) -> (i64, usize) {
        let (ordinal, month) = self.day.date(year);
        (
            (january_first(year) + ordinal) * DAY + i64::from(self.seconds),
            month,
        )
    }
}

impl RecurringOffset {
    /// Offsets are seconds east of UTC, subject to the fixed-offset bound.
    pub fn new(standard: i32, daylight: i32, start: Transition, end: Transition) -> Option<Self> {
        let valid_offset = |offset: i32| i64::from(offset).abs() < DAY;
        (valid_offset(standard) && valid_offset(daylight) && start.valid() && end.valid())
            .then_some(Self {
                standard,
                daylight,
                start,
                end,
            })
    }

    fn utc_transitions(self, year: i32) -> (i64, i64) {
        (
            self.start.civil(year).0 - i64::from(self.standard),
            self.end.civil(year).0 - i64::from(self.daylight),
        )
    }

    /// Select an offset from an absolute Unix second within the packed calendar's range.
    pub fn offset_at_utc(self, seconds: i64) -> Option<i32> {
        let year = calendar_year(seconds)?;
        let (start, end) = self.utc_transitions(year);
        let daylight = if start <= end {
            let (s, e) = if seconds < start {
                self.utc_transitions(year - 1)
            } else if seconds >= end {
                self.utc_transitions(year + 1)
            } else {
                (start, end)
            };
            (s..e).contains(&seconds)
        } else if seconds < end {
            let (s, e) = self.utc_transitions(year - 1);
            seconds >= s || seconds < e
        } else if seconds >= start {
            let (s, e) = self.utc_transitions(year + 1);
            seconds < e || seconds >= s
        } else {
            false
        };
        Some(if daylight {
            self.daylight
        } else {
            self.standard
        })
    }

    /// Classify a wall-clock second projected on the Unix civil calendar,
    /// before applying an offset. This is not the inverse of `offset_at_utc`:
    /// the selected native helper includes both endpoints of its fold interval.
    pub fn offset_at_local(self, civil_seconds: i64) -> Option<LocalOffset> {
        let year = calendar_year(civil_seconds)?;
        if self.standard == self.daylight {
            return Some(LocalOffset::Unique(self.standard));
        }
        let (start, start_month) = self.start.civil(year);
        let (end, end_month) = self.end.civil(year);
        let rising_at_start = self.standard < self.daylight;
        let (rise, fall, low, high) = if rising_at_start {
            (start, end, self.standard, self.daylight)
        } else {
            (end, start, self.daylight, self.standard)
        };
        let rise_after = rise + i64::from(high - low);
        let fall_after = fall - i64::from(high - low);
        let fold = LocalOffset::Fold {
            lower: low,
            higher: high,
        };
        let t = civil_seconds;
        // The native civil selector compares nominal months, including ties.
        let rise_first = rising_at_start == (start_month < end_month);
        Some(if rise_first {
            if t <= rise {
                LocalOffset::Unique(low)
            } else if t < rise_after {
                LocalOffset::Gap
            } else if t < fall_after {
                LocalOffset::Unique(high)
            } else if t <= fall {
                fold
            } else {
                LocalOffset::Unique(low)
            }
        } else if t < fall_after {
            LocalOffset::Unique(high)
        } else if t <= fall {
            fold
        } else if t < rise {
            LocalOffset::Unique(low)
        } else if t < rise_after {
            LocalOffset::Gap
        } else {
            LocalOffset::Unique(high)
        })
    }
}

/// Consume one unsigned decimal field. Leading zeroes do not impose a width limit.
fn decimal(input: &mut &[u8]) -> Option<u16> {
    let mut value = 0u16;
    let mut digits = 0;
    for &byte in *input {
        if !byte.is_ascii_digit() {
            break;
        }
        value = value.checked_mul(10)?.checked_add(u16::from(byte - b'0'))?;
        digits += 1;
    }
    *input = &input[digits..];
    (digits != 0).then_some(value)
}

fn clock_field(input: &mut &[u8], signed: bool, max_hour: u16) -> Option<i32> {
    let mut sign = 1;
    if signed {
        if let Some(rest) = input.strip_prefix(b"-") {
            sign = -1;
            *input = rest;
        } else if let Some(rest) = input.strip_prefix(b"+") {
            *input = rest;
        }
    }
    let hours = decimal(input)?;
    if hours > max_hour {
        return None;
    }
    let mut seconds = i32::from(hours) * 3600;
    for scale in [60, 1] {
        let Some(rest) = input.strip_prefix(b":") else {
            break;
        };
        *input = rest;
        let part = decimal(input)?;
        if part >= 60 {
            return None;
        }
        seconds += i32::from(part) * scale;
    }
    Some(sign * seconds)
}

impl Transition {
    /// Parse one complete POSIX transition. Extensions allow signed hours through 167.
    pub fn parse(mut text: &[u8], extended: bool) -> Option<Self> {
        let day = match text {
            [b'J', rest @ ..] => {
                text = rest;
                RuleDay::JulianSkippingLeap(decimal(&mut text)?)
            }
            [b'M', rest @ ..] => {
                text = rest;
                let month = decimal(&mut text)?.try_into().ok()?;
                text = text.strip_prefix(b".")?;
                let week = decimal(&mut text)?.try_into().ok()?;
                text = text.strip_prefix(b".")?;
                let weekday = decimal(&mut text)?.try_into().ok()?;
                RuleDay::MonthWeekday {
                    month,
                    week,
                    weekday,
                }
            }
            _ => RuleDay::JulianZeroBased(decimal(&mut text)?),
        };
        let seconds = if text.is_empty() {
            7200
        } else {
            text = text.strip_prefix(b"/")?;
            clock_field(&mut text, extended, if extended { 167 } else { 24 })?
        };
        (day.valid() && text.is_empty()).then_some(Self { day, seconds })
    }
}

/// Raw timezone rule offsets in seconds east of UTC, before fixed-offset conversion.
/// Abbreviations are validated but not retained.
#[derive(Clone, Copy, Debug)]
pub enum PosixOffset {
    Fixed(i32),
    Recurring(RecurringOffset),
}

fn skip_abbreviation(input: &mut &[u8]) -> Option<()> {
    let name = if let Some(rest) = input.strip_prefix(b"<") {
        let end = rest.iter().position(|&b| b == b'>')?;
        *input = &rest[end + 1..];
        &rest[..end]
    } else {
        let count = input.iter().take_while(|b| b.is_ascii_alphabetic()).count();
        let (name, rest) = input.split_at(count);
        *input = rest;
        name
    };
    valid_abbreviation(name).then_some(())
}

fn valid_abbreviation(name: &[u8]) -> bool {
    (3..=7).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'))
}

impl PosixOffset {
    /// Parse a complete rule without looking up zone files or reading process state.
    pub fn parse(mut text: &[u8], extended: bool) -> Option<Self> {
        skip_abbreviation(&mut text)?;
        // POSIX spells the correction to UTC, opposite to our offset.
        let standard = -clock_field(&mut text, true, 24)?;
        if text.is_empty() {
            return Some(Self::Fixed(standard));
        }
        skip_abbreviation(&mut text)?;
        let daylight = if text.starts_with(b",") {
            standard + 3600
        } else {
            -clock_field(&mut text, true, 24)?
        };
        let mut rules = text.strip_prefix(b",")?.splitn(2, |&b| b == b',');
        // Raw local time types admit hour 24 even though the fixed-offset
        // constructor in RecurringOffset::new requires less than a day.
        Some(Self::Recurring(RecurringOffset {
            standard,
            daylight,
            start: Transition::parse(rules.next()?, extended)?,
            end: Transition::parse(rules.next()?, extended)?,
        }))
    }

    pub fn offset_at_utc(self, seconds: i64) -> Option<i32> {
        match self {
            Self::Fixed(offset) => Some(offset),
            Self::Recurring(rule) => rule.offset_at_utc(seconds),
        }
    }

    pub fn offset_at_local(self, civil_seconds: i64) -> Option<LocalOffset> {
        match self {
            Self::Fixed(offset) => Some(LocalOffset::Unique(offset)),
            Self::Recurring(rule) => rule.offset_at_local(civil_seconds),
        }
    }
}

/// Failure stage when decoding the bytes following a TZif wide data block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FooterError {
    Encoding,
    Framing,
    Rule,
}

impl PosixOffset {
    /// The second header selects extended syntax. A blank footer leaves the
    /// table in control. Even a single LF satisfies both boundary checks.
    pub fn from_tzif_footer(bytes: &[u8], extended: bool) -> Result<Option<Self>, FooterError> {
        let text = std::str::from_utf8(bytes).map_err(|_| FooterError::Encoding)?;
        if !text.starts_with('\n') || !text.ends_with('\n') {
            return Err(FooterError::Framing);
        }
        let rule = bytes.trim_ascii();
        if rule.starts_with(b":") || rule.contains(&0) {
            return Err(FooterError::Framing);
        }
        if rule.is_empty() {
            return Ok(None);
        }
        Self::parse(rule, extended)
            .map(Some)
            .ok_or(FooterError::Rule)
    }
}

/// Selected TZif data after structural framing. Record contents and ordering
/// are still unchecked. Version is the wire byte (NUL, '2' or '3').
#[derive(Debug)]
pub struct TzifBlock<'a> {
    pub version: u8,
    pub time_width: usize,
    pub times: &'a [u8],
    pub indices: &'a [u8],
    pub types: &'a [u8],
    pub names: &'a [u8],
    pub leaps: &'a [u8],
    pub standard: &'a [u8],
    pub universal: &'a [u8],
    pub footer: Option<&'a [u8]>,
}

impl<'a> TzifBlock<'a> {
    /// Select the narrow block for v1, otherwise skip it and read the wide
    /// block. Its version is checked independently of the first header.
    pub fn select(bytes: &'a [u8]) -> Option<Self> {
        let (first, rest) = Self::read(bytes, 4)?;
        if first.version == 0 {
            return rest.is_empty().then_some(first);
        }
        let (mut wide, tail) = Self::read(rest, 8)?;
        wide.footer = Some(tail);
        Some(wide)
    }

    fn read(bytes: &'a [u8], time_width: usize) -> Option<(Self, &'a [u8])> {
        let (header, mut data) = bytes.split_at_checked(44)?;
        let version = header[4];
        if &header[..4] != b"TZif" || !matches!(version, 0 | b'2' | b'3') {
            return None;
        }
        let mut counts = header[20..]
            .chunks_exact(4)
            .map(|word| u32::from_be_bytes(word.try_into().unwrap()) as usize);
        let [utc, std, leap, time, kind, chars] = std::array::from_fn(|_| counts.next().unwrap());
        if kind == 0 || chars == 0 || (utc != 0 && utc != kind) || (std != 0 && std != kind) {
            return None;
        }
        let mut take = |count: usize, stride: usize| {
            let (field, rest) = data.split_at_checked(count.checked_mul(stride)?)?;
            data = rest;
            Some(field)
        };
        let block = Self {
            version,
            time_width,
            times: take(time, time_width)?,
            indices: take(time, 1)?,
            types: take(kind, 6)?,
            names: take(chars, 1)?,
            leaps: take(leap, time_width + 4)?,
            standard: take(std, 1)?,
            universal: take(utc, 1)?,
            footer: None,
        };
        Some((block, data))
    }

    /// Parse the suffix without validating the transition table itself.
    pub fn extra_rule(&self) -> Result<Option<PosixOffset>, FooterError> {
        match self.footer {
            None => Ok(None),
            Some(bytes) => PosixOffset::from_tzif_footer(bytes, self.version == b'3'),
        }
    }
}

/// Decoded TZif type. The name can refer to a suffix of another designation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TzifType<'a> {
    pub offset: i32,
    pub daylight: bool,
    pub name: Option<&'a [u8]>,
}

impl<'a> TzifBlock<'a> {
    /// Validate the complete type and indicator tables independently of
    /// transition ordering, leap corrections and the trailing rule.
    pub fn local_types(&self) -> Option<Vec<TzifType<'a>>> {
        let count = self.types.len() / 6;
        if count == 0
            || self.types.len() % 6 != 0
            || [self.standard, self.universal]
                .iter()
                .any(|v| !v.is_empty() && v.len() != count)
        {
            return None;
        }
        self.types
            .chunks_exact(6)
            .enumerate()
            .map(|(i, row)| {
                let offset = i32::from_be_bytes(row[..4].try_into().ok()?);
                if offset == i32::MIN || row[4] > 1 {
                    return None;
                }
                // Missing indicators default to zero. Only this exact pair fails.
                if self.standard.get(i).copied().unwrap_or(0) == 0
                    && self.universal.get(i) == Some(&1)
                {
                    return None;
                }
                let tail = self.names.get(usize::from(row[5])..)?;
                let bytes = tail.split_at(tail.iter().position(|&b| b == 0)?).0;
                if !bytes.is_empty() && !valid_abbreviation(bytes) {
                    return None;
                }
                Some(TzifType {
                    offset,
                    daylight: row[4] == 1,
                    name: (!bytes.is_empty()).then_some(bytes),
                })
            })
            .collect()
    }
}

/// Explicit transition history without leap corrections or a POSIX override.
#[derive(Debug)]
pub struct TzifTable<'a> {
    types: Vec<TzifType<'a>>,
    changes: Vec<(i64, usize)>,
}

impl<'a> TzifBlock<'a> {
    /// Reject histories that would require leap conversion or extrapolation
    /// by a nonempty footer, so callers never silently lose either rule.
    pub fn explicit_table(&self) -> Option<TzifTable<'a>> {
        if !self.leaps.is_empty() || self.extra_rule().ok()?.is_some() {
            return None;
        }
        self.history()
    }

    fn history(&self) -> Option<TzifTable<'a>> {
        if !matches!(self.time_width, 4 | 8)
            || self.indices.len().checked_mul(self.time_width)? != self.times.len()
        {
            return None;
        }
        let types = self.local_types()?;
        let mut changes = Vec::with_capacity(self.indices.len());
        for (word, &index) in self.times.chunks_exact(self.time_width).zip(self.indices) {
            let time = if self.time_width == 4 {
                i64::from(i32::from_be_bytes(word.try_into().ok()?))
            } else {
                i64::from_be_bytes(word.try_into().ok()?)
            };
            let kind = usize::from(index);
            if kind >= types.len() || changes.last().is_some_and(|&(prev, _)| prev >= time) {
                return None;
            }
            changes.push((time, kind));
        }
        Some(TzifTable { types, changes })
    }
}

impl<'a> TzifTable<'a> {
    /// A transition applies from its timestamp onward. Before the first
    /// change, including an empty history, use type zero.
    pub fn at_utc(&self, seconds: i64) -> TzifType<'a> {
        let end = self.changes.partition_point(|&(time, _)| time <= seconds);
        let kind = self.changes[..end].last().map_or(0, |&(_, kind)| kind);
        self.types[kind]
    }
}

/// Explicit transitions with checked Unix-to-leap conversion.
#[derive(Debug)]
pub struct TzifHistory<'a> {
    table: TzifTable<'a>,
    leaps: Vec<(i64, i32)>,
}

impl<'a> TzifBlock<'a> {
    /// Accept both timestamp widths. Nonempty footer rules need a separate
    /// consistency check against the final transition.
    pub fn leap_history(&self) -> Option<TzifHistory<'a>> {
        if self.extra_rule().ok()?.is_some() {
            return None;
        }
        let table = self.history()?;
        let mut records = self.leaps.chunks_exact(self.time_width + 4);
        if !records.remainder().is_empty() {
            return None;
        }
        let mut leaps = Vec::with_capacity(records.len());
        for record in &mut records {
            let (word, value) = record.split_at(self.time_width);
            let stamp = match self.time_width {
                4 => i64::from(i32::from_be_bytes(word.try_into().ok()?)),
                _ => i64::from_be_bytes(word.try_into().ok()?),
            };
            let correction = i32::from_be_bytes(value.try_into().ok()?);
            let valid = match leaps.last() {
                None => stamp >= 0 && correction.unsigned_abs() == 1,
                Some(&(previous, total)) => {
                    stamp.saturating_sub(previous) >= 28 * 86400 - 1
                        && correction.abs_diff(total) == 1
                }
            };
            if !valid {
                return None;
            }
            leaps.push((stamp, correction));
        }
        Some(TzifHistory { table, leaps })
    }
}

impl<'a> TzifHistory<'a> {
    /// Each correction replaces the previous total. Even an intermediate
    /// overflow fails the query. An empty transition table skips conversion.
    pub fn at_unix(&self, unix: i64) -> Option<TzifType<'a>> {
        let mut adjusted = unix;
        if !self.table.changes.is_empty() {
            for &(stamp, correction) in &self.leaps {
                if adjusted < stamp {
                    break;
                }
                adjusted = unix.checked_add(i64::from(correction))?;
            }
        }
        Some(self.table.at_utc(adjusted))
    }
}
