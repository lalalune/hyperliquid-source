//! Chain handoff inside the two observed JSON Locus visitors.
use super::ChainName;

/// Validate the required map prefix in declaration order at end of input.
/// The five flags are successful ctx, cls, scl, ftr and ust reads, in
/// locus_field order. Supply the slot populated by read_chain_field.
/// Later fields and the outer diagnostic position remain caller-owned.
pub fn map_chain_prefix(
    preceding: [bool; 5],
    slot: Option<ChainName>,
    pdl_present: bool,
) -> Result<ChainName, &'static str> {
    for (present, message) in preceding.into_iter().zip([
        "missing field `ctx`",
        "missing field `cls`",
        "missing field `scl`",
        "missing field `ftr`",
        "missing field `ust`",
    ]) {
        if !present {
            return Err(message);
        }
    }
    let name = slot.ok_or("missing field `chn`")?;
    if !pdl_present {
        return Err("missing field `pdl`");
    }
    Ok(name)
}

/// Project only the chain byte into successful Locus result storage.
/// Call after the remaining fields also succeed, before outer delimiter checks.
pub fn store_chain(result: &mut [u8; 0xba0], name: ChainName) {
    result[0xb9a] = name.tag();
}

use super::{read_next_chain_value, reader_position, skip, JsonValueRead};

/// Result before the outer sequence reader fixes any unpositioned error.
#[derive(Debug, Eq, PartialEq)]
pub enum SequenceChain {
    InvalidLength(&'static str),
    Separator {
        code: usize,
        line: usize,
        column: usize,
    },
    Value(JsonValueRead),
}

/// Resume after five successful positional reads. Consume the comma and
/// chain, leaving the next separator to the pdl reader. An early closing
/// bracket is left for the outer reader. Unsupported values commit nothing.
pub fn read_sequence_chain(
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
) -> Option<SequenceChain> {
    if *cursor > input.len() {
        return None;
    }
    let mut at = *cursor;
    let result = match sequence_more(input, &mut at) {
        Ok(false) => {
            SequenceChain::InvalidLength("invalid length 5, expected struct Locus with 16 elements")
        }
        Ok(true) => SequenceChain::Value(read_next_chain_value(input, &mut at, remaining)?),
        Err((code, line, column)) => SequenceChain::Separator { code, line, column },
    };
    *cursor = at;
    Some(result)
}

fn sequence_more(input: &[u8], cursor: &mut usize) -> Result<bool, (usize, usize, usize)> {
    *cursor = skip(input, *cursor);
    let code = match input.get(*cursor) {
        None => 2,
        Some(b']') => return Ok(false),
        Some(b',') => {
            *cursor = skip(input, *cursor + 1);
            match input.get(*cursor) {
                None => 5,
                Some(b']') => 21,
                Some(_) => return Ok(true),
            }
        }
        Some(_) => 7,
    };
    let (line, column) = reader_position(&input[..*cursor + usize::from(*cursor < input.len())]);
    Err((code, line, column))
}

/// Read one positional field. Only a successful end check yields absence.
/// Keep the explicit error exit for the two #115 pdl code comparisons.
#[inline(always)]
#[allow(clippy::needless_return)]
pub fn sequence_element<S, T, E>(
    state: &mut S,
    more: impl FnOnce(&mut S) -> Result<bool, E>,
    read: impl FnOnce(&mut S) -> Result<T, E>,
) -> Result<Option<T>, E> {
    if more(state)? {
        match read(state) {
            Err(e) => return Err(e),
            Ok(b) => Ok(Some(b)),
        }
    } else {
        Ok(None)
    }
}

/// Resume after five elements and leave the cursor before uaR. A wrong
/// value type needs a separate visitor and leaves all caller state intact.
pub fn read_sequence_chain_pdl(
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
) -> Option<Result<(ChainName, bool), LocusError>> {
    let (mut at, mut depth) = (*cursor, *remaining);
    let result = match read_locus_chain(ChainSite::Sequence, input, &mut at, &mut depth)? {
        Err(e) => Err(e),
        Ok(name) => {
            let value = sequence_element(
                &mut at,
                |pos| {
                    sequence_more(input, pos).map_err(|(c, l, k)| Some(LocusError::syntax(c, l, k)))
                },
                |pos| {
                    let (word, flag): (&[u8], bool) = match input.get(*pos) {
                        Some(b't') => (b"true", true),
                        Some(b'f') => (b"false", false),
                        _ => return Err(None),
                    };
                    for expected in word {
                        let code = match input.get(*pos) {
                            None => 5,
                            Some(actual) => {
                                *pos += 1;
                                if actual == expected {
                                    continue;
                                }
                                9
                            }
                        };
                        let (line, col) = reader_position(&input[..*pos]);
                        return Err(Some(LocusError::syntax(code, line, col)));
                    }
                    Ok(flag)
                },
            );
            let error = match value {
                Ok(Some(flag)) => {
                    (*cursor, *remaining) = (at, depth);
                    return Some(Ok((name, flag)));
                }
                Ok(None) => {
                    LocusError::message("invalid length 6, expected struct Locus with 16 elements")
                }
                Err(error) => error?,
            };
            Err(
                finish_locus(Container::Sequence, input, &mut at, &mut depth, Err(error))?
                    .unwrap_err(),
            )
        }
    };
    (*cursor, *remaining) = (at, depth);
    Some(result)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Container {
    Map,
    Sequence,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Diagnostic {
    Syntax(usize),
    Message(&'static str),
    Unknown(alloc::boxed::Box<str>),
    InvalidType(alloc::boxed::Box<str>),
}

#[derive(Debug, Eq, PartialEq)]
pub struct LocusError {
    pub diagnostic: Diagnostic,
    /// Zero requests position correction after checking the delimiter.
    pub line: usize,
    pub column: usize,
}

/// Finish an entered container after the visitor failed or all fields
/// succeeded. Depth is the budget inside the container. The visitor's
/// error wins, but even then the delimiter scan advances the reader.
/// Invalid cursors and depth overflow leave both inputs unchanged.
pub fn finish_locus(
    form: Container,
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
    visit: Result<ChainName, LocusError>,
) -> Option<Result<ChainName, LocusError>> {
    finish_visit(form, input, cursor, remaining, visit)
}

fn finish_visit<T>(
    form: Container,
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
    visit: Result<T, LocusError>,
) -> Option<Result<T, LocusError>> {
    if *cursor > input.len() {
        return None;
    }
    if let Some(depth) = remaining {
        *depth = depth.checked_add(1)?;
    }
    let mut at = skip(input, *cursor);
    let code = match (form, input.get(at)) {
        (Container::Map, Some(b'}')) | (Container::Sequence, Some(b']')) => {
            at += 1;
            None
        }
        (Container::Map, None) => Some(3),
        (Container::Sequence, None) => Some(2),
        (Container::Map, Some(b',')) => Some(21),
        (Container::Sequence, Some(b',')) => {
            at = skip(input, at + 1);
            Some(if input.get(at) == Some(&b']') { 21 } else { 22 })
        }
        _ => Some(22),
    };
    *cursor = at;
    Some(match visit {
        Err(mut error) => {
            if error.line == 0 {
                (error.line, error.column) = reader_position(&input[..at]);
            }
            Err(error)
        }
        Ok(name) => match code {
            None => Ok(name),
            Some(code) => {
                let (line, column) = reader_position(&input[..at + usize::from(at < input.len())]);
                Err(LocusError {
                    diagnostic: Diagnostic::Syntax(code),
                    line,
                    column,
                })
            }
        },
    })
}

/// Map entry after the decoded chn key, or sequence after element five.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainSite {
    Map(Option<ChainName>),
    Sequence,
}

impl LocusError {
    fn message(text: &'static str) -> Self {
        Self {
            diagnostic: Diagnostic::Message(text),
            line: 0,
            column: 0,
        }
    }

    fn syntax(code: usize, line: usize, column: usize) -> Self {
        Self {
            diagnostic: Diagnostic::Syntax(code),
            line,
            column,
        }
    }
}

fn chain_result(value: JsonValueRead) -> Result<ChainName, LocusError> {
    use super::JsonKeyError;
    let (diagnostic, line, column) = match value {
        JsonValueRead::InvalidType { error: e, .. } => {
            (Diagnostic::InvalidType(e.message), e.line, e.column)
        }
        JsonValueRead::Chain(key) => match key.result {
            Ok(name) => return Ok(name),
            Err(JsonKeyError::Syntax { code, line, column }) => {
                return Err(LocusError::syntax(code, line, column))
            }
            Err(JsonKeyError::Unknown(e)) => (Diagnostic::Unknown(e.message), e.line, e.column),
        },
    };
    Err(LocusError {
        diagnostic,
        line,
        column,
    })
}

/// On success retain the returned name and continue the visitor with its
/// current depth. On failure finish the enclosing container immediately.
/// None means the read is outside the model and commits neither state change.
pub fn read_locus_chain(
    site: ChainSite,
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
) -> Option<Result<ChainName, LocusError>> {
    use super::{read_chain_field, ChainFieldRead};
    let (mut at, mut depth) = (*cursor, *remaining);
    let (form, visit) = match site {
        ChainSite::Map(mut slot) => {
            let field = read_chain_field("chn", input, &mut at, &mut depth, &mut slot)?;
            let result = match field {
                ChainFieldRead::Other => return None,
                ChainFieldRead::Duplicate(text) => Err(LocusError::message(text)),
                ChainFieldRead::Value(value) => chain_result(value),
            };
            (Container::Map, result)
        }
        ChainSite::Sequence => {
            let result = match read_sequence_chain(input, &mut at, &mut depth)? {
                SequenceChain::InvalidLength(text) => Err(LocusError::message(text)),
                SequenceChain::Separator { code, line, column } => {
                    Err(LocusError::syntax(code, line, column))
                }
                SequenceChain::Value(value) => chain_result(value),
            };
            (Container::Sequence, result)
        }
    };
    let result = match visit {
        Ok(name) => Ok(name),
        Err(e) => finish_locus(form, input, &mut at, &mut depth, Err(e))?,
    };
    (*cursor, *remaining) = (at, depth);
    Some(result)
}

/// Inspect the next Locus map entry. On success leave the opening quote
/// (true) or closing brace (false) for the corresponding reader. Start
/// with first=true and the budget inside the map. Syntax failures finish
/// the container, preserving the scanner's peek position.
pub fn next_map_key(
    input: &[u8],
    cursor: &mut usize,
    first: &mut bool,
    remaining: &mut Option<u8>,
) -> Option<Result<bool, LocusError>> {
    if *cursor > input.len() {
        return None;
    }
    let mut at = skip(input, *cursor);
    let mut initial = *first;
    let result = match input.get(at) {
        None => Err(3),
        Some(b'}') => Ok(false),
        Some(byte) if initial => {
            initial = false;
            if *byte == b'"' {
                Ok(true)
            } else {
                Err(17)
            }
        }
        Some(b',') => {
            at = skip(input, at + 1);
            match input.get(at) {
                None => Err(5),
                Some(b'"') => Ok(true),
                Some(b'}') => Err(21),
                _ => Err(17),
            }
        }
        Some(_) => Err(8),
    };
    let outcome = match result {
        Ok(has_key) => Ok(has_key),
        Err(code) => {
            let (line, column) = reader_position(&input[..at + usize::from(at < input.len())]);
            let error = LocusError::syntax(code, line, column);
            finish_locus(Container::Map, input, &mut at, remaining, Err(error))?.map(|_| false)
        }
    };
    (*cursor, *first) = (at, initial);
    Some(outcome)
}

/// Partial Locus map state. Other field readers report successful reads
/// in preceding (ctx through ust) and pdl before resuming this visitor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapProgress {
    pub first: bool,
    pub preceding: [bool; 5],
    pub chain: Option<ChainName>,
    pub pdl: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MapHandoff {
    /// Key consumed, colon still pending. Tag 16 denotes an unknown field.
    Field(u8),
    /// End brace pending. The caller must validate fields after pdl.
    Prefix(ChainName),
}

impl MapProgress {
    /// Resume inside a map, consuming consecutive chain entries. Errors
    /// finish the container once. Unsupported reads roll back this call.
    pub fn resume(
        &mut self,
        input: &[u8],
        cursor: &mut usize,
        remaining: &mut Option<u8>,
    ) -> Option<Result<MapHandoff, LocusError>> {
        let (mut state, mut at, mut depth) = (*self, *cursor, *remaining);
        let outcome = loop {
            let error = match next_map_key(input, &mut at, &mut state.first, &mut depth)? {
                Err(e) => break Err(e),
                Ok(false) => match map_chain_prefix(state.preceding, state.chain, state.pdl) {
                    Ok(name) => break Ok(MapHandoff::Prefix(name)),
                    Err(message) => LocusError::message(message),
                },
                Ok(true) => {
                    let (after, key) = super::quoted_text(input, at + 1, false)?;
                    at = after;
                    match key {
                        Err(code) => {
                            let (line, column) = reader_position(&input[..at]);
                            LocusError::syntax(code, line, column)
                        }
                        Ok(key) => {
                            let tag = super::locus_field(&mut [0; 2], &key)[1];
                            if tag != 5 {
                                break Ok(MapHandoff::Field(tag));
                            }
                            match read_locus_chain(
                                ChainSite::Map(state.chain),
                                input,
                                &mut at,
                                &mut depth,
                            )? {
                                Err(e) => break Err(e),
                                Ok(name) => state.chain = Some(name),
                            }
                            continue;
                        }
                    }
                }
            };
            break finish_locus(Container::Map, input, &mut at, &mut depth, Err(error))?
                .map(MapHandoff::Prefix);
        };
        (*self, *cursor, *remaining) = (state, at, depth);
        Some(outcome)
    }
}

/// Handoff after applying all required-field checks to an entered map.
#[derive(Debug, Eq, PartialEq)]
pub enum MapStep {
    /// A sibling reader must consume this value and update its presence.
    Field(u8),
    /// The closing brace has been consumed and depth restored.
    Complete(ChainName),
}

impl MapProgress {
    /// Supply successful sibling reads in blp, qus, ctr, uac, vlt, hcm,
    /// pmu order. Absent uaR and msc take default paths in both visitors.
    /// As in resume, unsupported input leaves the caller state untouched.
    pub fn resume_checked(
        &mut self,
        required_tail: [bool; 7],
        input: &[u8],
        cursor: &mut usize,
        remaining: &mut Option<u8>,
    ) -> Option<Result<MapStep, LocusError>> {
        let (mut state, mut at, mut depth) = (*self, *cursor, *remaining);
        let result = match state.resume(input, &mut at, &mut depth)? {
            Err(error) => Err(error),
            Ok(MapHandoff::Field(tag)) => Ok(MapStep::Field(tag)),
            Ok(MapHandoff::Prefix(name)) => {
                let mut visit = Ok(name);
                for (present, message) in required_tail.into_iter().zip([
                    "missing field `blp`",
                    "missing field `qus`",
                    "missing field `ctr`",
                    "missing field `uac`",
                    "missing field `vlt`",
                    "missing field `hcm`",
                    "missing field `pmu`",
                ]) {
                    if !present {
                        visit = Err(LocusError::message(message));
                        break;
                    }
                }
                finish_locus(Container::Map, input, &mut at, &mut depth, visit)?
                    .map(MapStep::Complete)
            }
        };
        (*self, *cursor, *remaining) = (state, at, depth);
        Some(result)
    }
}

impl MapStep {
    /// Project the chain and both defaultable map slots into a partial
    /// record. Present inputs are opaque successful reader outputs, never
    /// dereferenced. This byte projection does not transfer ownership.
    /// A pending field leaves the entire record untouched.
    pub fn project_record(
        &self,
        record: &mut [u8; 0xba0],
        ua_r: Option<&[u8; 32]>,
        msc: Option<&[u8; 64]>,
    ) {
        let Self::Complete(name) = self else { return };
        store_chain(record, *name);
        let ua = &mut record[0x9f8..0xa18];
        if let Some(value) = ua_r {
            ua.copy_from_slice(value);
        } else {
            ua.fill(0);
            ua[8..16].copy_from_slice(&8u64.to_le_bytes());
        }
        let slot = &mut record[0xa38..0xa78];
        if let Some(value) = msc {
            slot.copy_from_slice(value);
        } else {
            // The final five bytes come from scratch with no established
            // default. Only project the known prefix through the flag byte.
            slot[..59].fill(0);
            slot[8..16].copy_from_slice(&8u64.to_le_bytes());
            slot[32..40].copy_from_slice(&0.4f64.to_le_bytes());
        }
    }
}

/// The part of a completed positional record supplied by chain, pdl,
/// uaR and msc. Reader output bytes are opaque and convey no ownership.
#[derive(Debug, Eq, PartialEq)]
pub struct SequenceSlots {
    pub chain: ChainName,
    pub pdl: bool,
    pub ua_r: [u8; 32],
    pub msc: Option<[u8; 64]>,
}

impl SequenceSlots {
    pub fn project_record(&self, record: &mut [u8; 0xba0]) {
        MapStep::Complete(self.chain).project_record(record, Some(&self.ua_r), self.msc.as_ref());
        record[0xb98] = self.pdl.into();
        if self.msc.is_none() {
            // Only the sequence keeps the low five bytes of the absence
            // tag in the result scratch slot through the final copy.
            record[0xa73..0xa78].copy_from_slice(&[1, 0, 0, 0, 0]);
        }
    }
}

/// Continue after the first five elements. uaR and msc callbacks start
/// on a value and return its successful reader bytes or visitor error.
/// The middle callback consumes the seven required siblings including
/// their separators. All callbacks leave the next delimiter unread.
/// Cursor and depth are local until the supported path finishes.
pub fn read_sequence_slots(
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
    ua_r: impl FnOnce(&[u8], &mut usize, &mut Option<u8>) -> Result<[u8; 32], LocusError>,
    middle: impl FnOnce(&[u8], &mut usize, &mut Option<u8>) -> Result<(), LocusError>,
    msc: impl FnOnce(&[u8], &mut usize, &mut Option<u8>) -> Result<[u8; 64], LocusError>,
) -> Option<Result<SequenceSlots, LocusError>> {
    let (mut at, mut depth) = (*cursor, *remaining);
    let (name, pdl) = match read_sequence_chain_pdl(input, &mut at, &mut depth)? {
        Ok(pair) => pair,
        Err(e) => {
            (*cursor, *remaining) = (at, depth);
            return Some(Err(e));
        }
    };
    let more = |pos: &mut usize| {
        if *pos > input.len() {
            return Err(LocusError::syntax(2, 0, 0));
        }
        sequence_more(input, pos).map_err(|(c, l, k)| LocusError::syntax(c, l, k))
    };
    let visit = (|| {
        let ua_r = sequence_element(&mut at, more, |pos| ua_r(input, pos, &mut depth))?
            .ok_or_else(|| {
                LocusError::message("invalid length 8, expected struct Locus with 16 elements")
            })?;
        middle(input, &mut at, &mut depth)?;
        let msc = sequence_element(&mut at, more, |pos| msc(input, pos, &mut depth))?;
        Ok(SequenceSlots {
            chain: name,
            pdl,
            ua_r,
            msc,
        })
    })();
    let result = finish_visit(Container::Sequence, input, &mut at, &mut depth, visit)?;
    (*cursor, *remaining) = (at, depth);
    Some(result)
}
