//! Seven-field governance record at #115 VA 0x241d410.
use super::{append_category_field, append_name, try_append_quorum, ProposalCategory};

pub struct Proposal<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub proposer: [u8; 20],
    pub quorum: u64,
    pub category: ProposalCategory,
}

/// Direct helper calls other than the nested end and votes writers.
/// Quorum and category include their keys in named mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalField<'a> {
    Title(&'a str),
    Description(&'a str),
    VotesKey,
    ProposerKey,
    Proposer([u8; 20]),
    Quorum(u64),
    Category(ProposalCategory),
}

/// Arguments to the string and unsigned writers at 0x25e8bf0 and 0x25e9f10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalValue<'a> {
    Text(&'a str),
    Unsigned(u64),
}

impl ProposalValue<'_> {
    pub fn append(self, out: &mut Vec<u8>) {
        match self {
            Self::Text(value) => text(out, value),
            Self::Unsigned(value) => super::append_uint(out, value),
        }
    }
}

impl ProposalField<'_> {
    /// Write the entire helper output. Text lengths must fit u32.
    pub fn append(self, out: &mut Vec<u8>, named: bool) {
        self.try_append(out, named, |buf, value| {
            value.append(buf);
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
    }

    /// Delegate the inner write after any inline key. Category writes
    /// directly and never invokes the string or integer helper.
    pub fn try_append<E>(
        self,
        out: &mut Vec<u8>,
        named: bool,
        write: impl FnOnce(&mut Vec<u8>, ProposalValue<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        use ProposalValue::*;
        match self {
            Self::Title(value) | Self::Description(value) => write(out, Text(value)),
            Self::VotesKey => write(out, Text("votes")),
            Self::ProposerKey => write(out, Text("proposer")),
            Self::Proposer(bytes) => write(
                out,
                Text(std::str::from_utf8(&address_text(bytes)).unwrap()),
            ),
            Self::Quorum(value) => {
                try_append_quorum(out, named.into(), value, |out, n| write(out, Unsigned(n)))
            }
            Self::Category(value) => {
                append_category_field(out, named.into(), value);
                Ok(())
            }
        }
    }
}

impl Proposal<'_> {
    /// Supply one MessagePack value each for end and votes. On error the
    /// buffer keeps all bytes written so far, including the map key.
    ///
    /// # Panics
    /// Text fields must fit MessagePack's u32 byte length.
    pub fn append<E>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        end: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
        votes: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.try_append(out, named, end, votes, |buf, field| {
            field.append(buf, named);
            Ok(())
        })
    }

    /// Stop at the first failed helper. The first three keys are inline,
    /// while votes and proposer keys have separate fallible calls.
    pub fn try_append<E>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        end: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
        votes: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
        write: impl FnMut(&mut Vec<u8>, ProposalField<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.fields(
            out,
            named,
            write,
            |_, buf| end(buf),
            |_, buf| votes(buf),
            |write, buf, field| write(buf, field),
        )
    }

    /// Write all seven fields with one fallible string and integer sink.
    /// Inline keys and choice/category names bypass the sink. The writer
    /// can use ProposalValue::append to commit a value. An error leaves
    /// the current prefix intact and consumes no further votes.
    ///
    /// # Panics
    /// Text lengths and vote count must fit u32.
    pub fn try_append_values<E>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        end: ProposalEnd,
        votes: impl ExactSizeIterator<Item = Vote>,
        write: impl FnMut(&mut Vec<u8>, ProposalValue<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.fields(
            out,
            named,
            write,
            |write, buf| write(buf, ProposalValue::Text(&end.formatted())),
            |write, buf| {
                try_append_votes(buf, named, votes, |buf, field| match field {
                    VoteField::Voter(bytes) => write(
                        buf,
                        ProposalValue::Text(std::str::from_utf8(&address_text(bytes)).unwrap()),
                    ),
                    VoteField::Weight(value) => write(buf, ProposalValue::Unsigned(value)),
                })
            },
            |write, buf, field| field.try_append(buf, named, write),
        )
    }

    fn fields<E, W>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        mut state: W,
        end: impl FnOnce(&mut W, &mut Vec<u8>) -> Result<(), E>,
        votes: impl FnOnce(&mut W, &mut Vec<u8>) -> Result<(), E>,
        mut field: impl FnMut(&mut W, &mut Vec<u8>, ProposalField<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let writer = &mut state;
        use ProposalField::*;
        out.push(if named { 0x87 } else { 0x97 });
        if named {
            append_name(out, "title");
        }
        field(writer, out, Title(self.title))?;
        if named {
            append_name(out, "description");
        }
        field(writer, out, Description(self.description))?;
        if named {
            append_name(out, "end");
        }
        end(writer, out)?;
        if named {
            field(writer, out, VotesKey)?;
        }
        votes(writer, out)?;
        if named {
            field(writer, out, ProposerKey)?;
        }
        field(writer, out, Proposer(self.proposer))?;
        field(writer, out, Quorum(self.quorum))?;
        field(writer, out, Category(self.category))
    }
}

fn text(out: &mut Vec<u8>, value: &str) {
    let len = u32::try_from(value.len()).expect("MessagePack string length");
    text_header(out, len);
    out.extend_from_slice(value.as_bytes());
}

fn text_header(out: &mut Vec<u8>, len: u32) {
    match len {
        0..=31 => out.push(0xa0 | len as u8),
        32..=255 => out.extend_from_slice(&[0xd9, len as u8]),
        256..=65535 => {
            out.push(0xda);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(0xdb);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
}

fn address(out: &mut Vec<u8>, bytes: [u8; 20]) {
    text(out, std::str::from_utf8(&address_text(bytes)).unwrap());
}

fn address_text(bytes: [u8; 20]) -> [u8; 42] {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = [0; 42];
    result[..2].copy_from_slice(b"0x");
    for (pair, byte) in result[2..].chunks_exact_mut(2).zip(bytes) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    result
}

/// One element of the proposal votes sequence at #115 VA 0x228dc90.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vote {
    pub voter: [u8; 20],
    pub choice: super::VoteChoice,
    pub weight: u64,
}

/// Fallible values within a proposal vote pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoteField {
    Voter([u8; 20]),
    Weight(u64),
}

impl VoteField {
    pub fn append(self, out: &mut Vec<u8>) {
        match self {
            Self::Voter(bytes) => address(out, bytes),
            Self::Weight(value) => super::append_uint(out, value),
        }
    }
}

impl Vote {
    /// The outer pair stays positional even when the inner record has keys.
    pub fn append(&self, out: &mut Vec<u8>, named: bool) {
        self.try_append(out, named, &mut |buf, field| {
            field.append(buf);
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
    }

    fn try_append<E>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        write: &mut impl FnMut(&mut Vec<u8>, VoteField) -> Result<(), E>,
    ) -> Result<(), E> {
        out.push(0x92);
        write(out, VoteField::Voter(self.voter))?;
        out.push(if named { 0x82 } else { 0x92 });
        if named {
            append_name(out, "choice");
        }
        append_name(out, self.choice.name());
        if named {
            append_name(out, "weight");
        }
        write(out, VoteField::Weight(self.weight))
    }
}

/// Write votes in iteration order. The callback writes each voter and
/// weight (see VoteField::append). Its first error leaves the prefix
/// intact and stops iteration, including inside Proposal::append.
///
/// # Panics
/// The vote count must fit u32.
pub fn try_append_votes<E>(
    out: &mut Vec<u8>,
    named: bool,
    votes: impl ExactSizeIterator<Item = Vote>,
    mut write: impl FnMut(&mut Vec<u8>, VoteField) -> Result<(), E>,
) -> Result<(), E> {
    array_header(
        out,
        u32::try_from(votes.len()).expect("MessagePack vote count"),
    );
    for vote in votes {
        vote.try_append(out, named, &mut write)?;
    }
    Ok(())
}

/// Write votes in logical order, including across a wrapped deque.
/// The sequence header is independent of the record naming mode.
///
/// # Panics
/// The item count must fit a MessagePack u32 length.
pub fn append_votes(out: &mut Vec<u8>, named: bool, votes: &std::collections::VecDeque<Vote>) {
    array_header(
        out,
        u32::try_from(votes.len()).expect("MessagePack vote count"),
    );
    for vote in votes {
        vote.append(out, named);
    }
}

fn array_header(out: &mut Vec<u8>, len: u32) {
    match len {
        0..=15 => out.push(0x90 | len as u8),
        16..=65535 => {
            out.push(0xdc);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(0xdd);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
}

impl Proposal<'_> {
    /// Serialize the proposal with its votes. The end writer supplies a
    /// single MessagePack value and may fail before the votes field.
    ///
    /// # Panics
    /// Text lengths and vote count must fit u32.
    pub fn append_with_votes<E>(
        &self,
        out: &mut Vec<u8>,
        named: bool,
        end: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
        votes: &std::collections::VecDeque<Vote>,
    ) -> Result<(), E> {
        self.append(out, named, end, |buf| {
            append_votes(buf, named, votes);
            Ok(())
        })
    }
}

/// Write the tree representation in key order. The caller supplies a map
/// whose byte ordering agrees with the source tree's in-order traversal.
///
/// # Panics
/// The item count must fit a MessagePack u32 length.
pub fn append_vote_map(
    out: &mut Vec<u8>,
    named: bool,
    votes: &std::collections::BTreeMap<[u8; 20], (super::VoteChoice, u64)>,
) {
    array_header(
        out,
        u32::try_from(votes.len()).expect("MessagePack vote count"),
    );
    for (&voter, &(choice, weight)) in votes {
        Vote {
            voter,
            choice,
            weight,
        }
        .append(out, named);
    }
}

/// Proposal end time at +88. The packed year is signed. Only valid clock
/// fields are supported. The date word's low three bits are ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposalEnd {
    year: i32,
    month: usize,
    day: u32,
    seconds: u32,
    nanos: u32,
}

impl ProposalEnd {
    /// Read the three little-endian words after conversion to host integers.
    /// Bit 3 selects the common-year table. This does not check whether
    /// the supplied year flags agree with the Gregorian calendar.
    pub fn from_words(date: u32, seconds: u32, nanos: u32) -> Option<Self> {
        let year = (date as i32) >> 13;
        let mut day = (date >> 4) & 511;
        if day == 0 || seconds >= 86400 || nanos >= 2_000_000_000 {
            return None;
        }
        if nanos >= 1_000_000_000 && seconds % 60 != 59 {
            return None;
        }
        let feb = if date & 8 == 0 { 29 } else { 28 };
        for (index, days) in [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            .into_iter()
            .enumerate()
        {
            if day <= days {
                return Some(Self {
                    year,
                    month: index + 1,
                    day,
                    seconds,
                    nanos,
                });
            }
            day -= days;
        }
        None
    }

    /// Append one MessagePack value for the end callback in Proposal::append.
    pub fn append(self, out: &mut Vec<u8>) {
        text(out, &self.formatted());
    }

    fn formatted(self) -> String {
        use std::fmt::Write;
        let mut value = if (0..10000).contains(&self.year) {
            format!("{:04}", self.year)
        } else {
            format!("{:+05}", self.year)
        };
        write!(
            value,
            "-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.month,
            self.day,
            self.seconds / 3600,
            self.seconds / 60 % 60,
            self.seconds % 60 + self.nanos / 1_000_000_000
        )
        .unwrap();
        let fraction = self.nanos % 1_000_000_000;
        if fraction != 0 {
            let (digits, divisor) = if fraction % 1_000_000 == 0 {
                (3, 1_000_000)
            } else if fraction % 1000 == 0 {
                (6, 1000)
            } else {
                (9, 1)
            };
            write!(value, ".{:0digits$}", fraction / divisor).unwrap();
        }
        value
    }
}

#[cfg(test)]
#[path = "proposal_tests.rs"]
mod tests;
