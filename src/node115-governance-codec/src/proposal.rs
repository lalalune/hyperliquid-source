//! Seven-field governance record at #115 VA 0x241d410.
use super::{append_category_field, append_name, append_quorum_field, ProposalCategory};

pub struct Proposal<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub proposer: [u8; 20],
    pub quorum: u64,
    pub category: ProposalCategory,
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
        let key = |buf: &mut Vec<u8>, name| {
            if named {
                append_name(buf, name);
            }
        };
        out.push(if named { 0x87 } else { 0x97 });
        key(out, "title");
        text(out, self.title);
        key(out, "description");
        text(out, self.description);
        key(out, "end");
        end(out)?;
        key(out, "votes");
        votes(out)?;
        key(out, "proposer");
        address(out, self.proposer);
        append_quorum_field(out, named.into(), self.quorum);
        append_category_field(out, named.into(), self.category);
        Ok(())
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

#[test]
fn long_string_headers_match_target_before_copy() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-record/target.log"
    );
    let mut cases = 0;
    for row in log.lines().filter_map(|line| line.strip_prefix("header ")) {
        let (size, expected) = row.split_once(' ').unwrap();
        let mut bytes = Vec::new();
        text_header(&mut bytes, size.parse().unwrap());
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
        cases += 1;
    }
    assert_eq!(cases, 4);
}

fn address(out: &mut Vec<u8>, bytes: [u8; 20]) {
    out.extend_from_slice(b"\xd9\x2a0x");
    const HEX: &[u8] = b"0123456789abcdef";
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 15)]);
    }
}

/// One element of the proposal votes sequence at #115 VA 0x228dc90.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vote {
    pub voter: [u8; 20],
    pub choice: super::VoteChoice,
    pub weight: u64,
}

impl Vote {
    /// The outer pair stays positional even when the inner record has keys.
    pub fn append(&self, out: &mut Vec<u8>, named: bool) {
        out.push(0x92);
        address(out, self.voter);
        out.push(if named { 0x82 } else { 0x92 });
        if named {
            append_name(out, "choice");
        }
        append_name(out, self.choice.name());
        if named {
            append_name(out, "weight");
        }
        super::append_uint(out, self.weight);
    }
}

#[test]
fn voter_pairs_match_target() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-vote-pair/target.log"
    );
    let mut count = 0;
    for row in log.lines().filter_map(|s| s.strip_prefix("wire ")) {
        let mut f = row.split_whitespace();
        let named = f.next().unwrap() == "1";
        let vote = Vote {
            voter: std::array::from_fn(|i| i as u8),
            choice: super::VoteChoice::from_tag(f.next().unwrap().parse().unwrap()),
            weight: f.next().unwrap().parse().unwrap(),
        };
        let expected = f.next().unwrap();
        for room in [0, 128] {
            let mut out = Vec::with_capacity(room);
            out.extend_from_slice(b"abc");
            vote.append(&mut out, named);
            assert_eq!(&out[..3], b"abc");
            let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected);
            count += 1;
        }
    }
    assert_eq!(count, 160);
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

#[test]
fn votes_match_target_through_proposal() {
    use std::collections::VecDeque;
    fn ring(cap: usize, head: usize, len: usize) -> VecDeque<Vote> {
        let mut slots = VecDeque::with_capacity(cap);
        for i in 0..cap {
            slots.push_back(Vote {
                voter: [255 - i as u8; 20],
                choice: super::VoteChoice::from_tag((i % 3) as u8),
                weight: 127 + i as u64,
            });
        }
        for _ in 0..head {
            let item = slots.pop_front().unwrap();
            slots.push_back(item);
        }
        slots.truncate(len);
        if head + len > cap {
            assert!(!slots.as_slices().1.is_empty());
        }
        slots
    }
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-votes/target.log"
    );
    let mut counts = [0; 3];
    for row in log.lines() {
        let fields: Vec<_> = row.split_whitespace().collect();
        for room in [0, 2048] {
            let mut out = Vec::with_capacity(room);
            out.extend_from_slice(b"abc");
            match fields[0] {
                "header" => {
                    array_header(&mut out, fields[1].parse().unwrap());
                    counts[0] += 1;
                }
                "wire" | "empty-root" => {
                    let votes = if fields[0] == "wire" {
                        ring(
                            fields[2].parse().unwrap(),
                            fields[3].parse().unwrap(),
                            fields[4].parse().unwrap(),
                        )
                    } else {
                        VecDeque::new()
                    };
                    append_votes(&mut out, fields[1] == "1", &votes);
                    counts[1] += 1;
                }
                "parent" => {
                    let proposal = Proposal {
                        title: "",
                        description: "",
                        proposer: std::array::from_fn(|i| i as u8),
                        quorum: 256,
                        category: ProposalCategory::from_tag(0).unwrap(),
                    };
                    proposal
                        .append_with_votes(
                            &mut out,
                            fields[1] == "1",
                            |buf| {
                                buf.push(0xc0);
                                Ok::<_, ()>(())
                            },
                            &ring(3, 2, 3),
                        )
                        .unwrap();
                    counts[2] += 1;
                }
                _ => continue,
            }
            assert_eq!(&out[..3], b"abc");
            let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, *fields.last().unwrap());
        }
    }
    assert_eq!(counts, [14, 40, 4]);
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

#[test]
fn tree_matches_target_across_internal_keys() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-tree/target.log"
    );
    let mut cases = 0;
    for row in log.lines().filter_map(|s| s.strip_prefix("wire ")) {
        let mut fields = row.split_whitespace();
        let named = fields.next().unwrap() == "1";
        let count = fields.next().unwrap().parse::<u8>().unwrap();
        let map = (0..count)
            .rev()
            .map(|i| {
                (
                    [i; 20],
                    (super::VoteChoice::from_tag(i % 3), 127 + u64::from(i)),
                )
            })
            .collect();
        let mut out = b"abc".to_vec();
        append_vote_map(&mut out, named, &map);
        assert_eq!(&out[..3], b"abc");
        let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, fields.next().unwrap());
        cases += 1;
    }
    assert_eq!(cases, 12);
}
