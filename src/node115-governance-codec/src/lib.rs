//! Node #115 governance enum MessagePack codecs, from the RE-005 codec packet.

pub mod proposal;

pub const TARGET_SHA256: &str = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VoteChoice {
    Yes = 0,
    No = 1,
    Abstain = 2,
}

impl VoteChoice {
    pub const fn from_tag(tag: u8) -> Self {
        match tag {
            0 => Self::Yes,
            1 => Self::No,
            _ => Self::Abstain,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Abstain => "abstain",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProposalCategory {
    Accelerated = 0,
    Constitutional = 1,
    Ecosystem = 2,
    Electoral = 3,
}

impl ProposalCategory {
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Accelerated),
            1 => Some(Self::Constitutional),
            2 => Some(Self::Ecosystem),
            3 => Some(Self::Electoral),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Accelerated => "accelerated",
            Self::Constitutional => "constitutional",
            Self::Ecosystem => "ecosystem",
            Self::Electoral => "electoral",
        }
    }
}

/// Encode the total vote serializer: every tag other than 0 and 1 selects abstain.
pub fn encode_vote(tag: u8) -> Vec<u8> {
    encode_name(VoteChoice::from_tag(tag).name())
}

/// Encode only the defined category jump-table arms (tags 0 through 3).
/// The captured target has no checked fallback for other tags, so they are not
/// assigned a reconstructed wire result here.
pub fn encode_category(tag: u8) -> Option<Vec<u8>> {
    ProposalCategory::from_tag(tag).map(|category| encode_name(category.name()))
}

/// Append quorum as written by #115 VA 0x2459ba0 and its unsigned writer.
pub fn append_quorum_field(out: &mut Vec<u8>, mode: u8, quorum: u64) {
    try_append_quorum(out, mode, quorum, |out, value| {
        append_uint(out, value);
        Ok::<_, std::convert::Infallible>(())
    })
    .unwrap();
}

/// Reproduce the result-buffer writes at #115 VA 0x2459ba0. The callback
/// supplies the two words returned by the unsigned writer at 0x25e9f10.
/// On success only the discriminant is overwritten. The remaining words
/// may still contain an earlier error and must be ignored in that case.
#[inline]
pub fn write_quorum_status(
    status: &mut [u64; 3],
    out: &mut Vec<u8>,
    mode: u8,
    quorum: u64,
    write: impl FnOnce(&mut Vec<u8>, u64) -> [u64; 2],
) {
    append_quorum_key(out, mode);
    let result = write(out, quorum);
    const ERROR: u64 = 1 << 63;
    status[0] = if result[0] == 2 {
        ERROR + 4
    } else {
        let detail = result[1];
        status[1] = result[0];
        status[2] = detail;
        ERROR
    };
}

#[inline]
fn append_quorum_key(out: &mut Vec<u8>, mode: u8) {
    if mode != 0 {
        out.extend_from_slice(&[0xa6]);
        out.extend_from_slice(b"quorum");
    }
}

fn try_append_quorum<E>(
    out: &mut Vec<u8>,
    mode: u8,
    quorum: u64,
    write: impl FnOnce(&mut Vec<u8>, u64) -> Result<(), E>,
) -> Result<(), E> {
    append_quorum_key(out, mode);
    write(out, quorum)
}

fn append_uint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=127 => out.push(value as u8),
        128..=255 => out.extend_from_slice(&[0xcc, value as u8]),
        256..=65535 => {
            out.push(0xcd);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        65536..=0xffff_ffff => {
            out.push(0xce);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(0xcf);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Append the proposal category field at #115 VA 0x245a590.
/// The serializer byte at +0x1b gates the key. Only zero omits it.
/// The typed input restricts dispatch to the four defined table entries.
pub fn append_category_field(out: &mut Vec<u8>, mode: u8, category: ProposalCategory) {
    if mode != 0 {
        append_name(out, "category");
    }
    append_name(out, category.name());
}

/// Decode exact visitor names after the target's lossy UTF-8 conversion.
pub fn visit_vote(bytes: &[u8]) -> Option<VoteChoice> {
    match String::from_utf8_lossy(bytes).as_ref() {
        "yes" => Some(VoteChoice::Yes),
        "no" => Some(VoteChoice::No),
        "abstain" => Some(VoteChoice::Abstain),
        _ => None,
    }
}

/// Decode an exact category name after the target's lossy UTF-8 conversion.
pub fn visit_category(bytes: &[u8]) -> Option<ProposalCategory> {
    match String::from_utf8_lossy(bytes).as_ref() {
        "accelerated" => Some(ProposalCategory::Accelerated),
        "constitutional" => Some(ProposalCategory::Constitutional),
        "ecosystem" => Some(ProposalCategory::Ecosystem),
        "electoral" => Some(ProposalCategory::Electoral),
        _ => None,
    }
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(name.len() + 1);
    append_name(&mut result, name);
    result
}

fn append_name(result: &mut Vec<u8>, name: &str) {
    let bytes = name.as_bytes();
    debug_assert!(bytes.len() <= 31);
    result.push(0xa0 | bytes.len() as u8); // MessagePack fixstr
    result.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIALIZERS: &str = include_str!(
        "../../../research/work-items/action-wire-gov-vote-codec-115/serializer-cases.tsv"
    );
    const VISITORS: &str = include_str!(
        "../../../research/work-items/action-wire-gov-vote-codec-115/visitor-cases.tsv"
    );

    fn decode_hex(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => panic!("invalid hex"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn proposal_record_matches_target_and_nested_error_prefixes() {
        let log = include_str!(
            "../../../research/work-items/RE-005-node115-action-named-wire/proposal-record/target.log"
        );
        let mut counts = [0; 3];
        for row in log.lines() {
            let fields: Vec<_> = row.split_whitespace().collect();
            let (fault, hex) = match fields[0] {
                "wire" => (0, fields[5]),
                "fault" if fields[5] == "0x226cf70" => (1, fields[6]),
                "fault" if fields[5] == "0x2d57390" => (2, fields[6]),
                _ => continue,
            };
            let title = "T".repeat(fields[3].parse().unwrap());
            let proposal = proposal::Proposal {
                title: &title,
                description: "xyz",
                proposer: std::array::from_fn(|i| i as u8),
                quorum: fields[4].parse().unwrap(),
                category: ProposalCategory::from_tag(fields[2].parse().unwrap()).unwrap(),
            };
            for spare in [0, 2000] {
                let mut out = Vec::with_capacity(3 + spare);
                out.extend_from_slice(b"abc");
                let result = proposal.append(
                    &mut out,
                    fields[1] == "1",
                    |buf| {
                        if fault == 1 {
                            return Err(1);
                        }
                        buf.push(0xc0);
                        Ok(())
                    },
                    |buf| {
                        assert_ne!(fault, 1);
                        if fault == 2 {
                            return Err(2);
                        }
                        buf.push(0x90);
                        Ok(())
                    },
                );
                assert_eq!(result, if fault == 0 { Ok(()) } else { Err(fault) });
                assert_eq!(&out[..3], b"abc");
                assert_eq!(&out[3..], decode_hex(hex));
                counts[fault] += 1;
            }
        }
        assert_eq!(counts, [80, 80, 80]);
    }

    #[test]
    fn quorum_boundary_encodings_match_target() {
        let log = include_str!(
            "../../../research/work-items/RE-005-node115-action-named-wire/proposal-quorum/target.log"
        );
        let mut count = 0;
        for row in log.lines().filter_map(|line| line.strip_prefix("wire ")) {
            let mut fields = row.split_whitespace();
            let mode = fields.next().unwrap().parse().unwrap();
            let quorum = fields.next().unwrap().parse().unwrap();
            let expected = decode_hex(fields.next().unwrap());
            for spare in 0..=16 {
                let mut output = Vec::with_capacity(3 + spare);
                output.extend_from_slice(b"abc");
                append_quorum_field(&mut output, mode, quorum);
                assert_eq!(&output[..3], b"abc");
                assert_eq!(&output[3..], expected);
                count += 1;
            }
        }
        assert_eq!(count, 748);
    }

    #[test]
    fn category_field_matches_target_with_prefix_and_tight_buffers() {
        let log = include_str!(
            "../../../research/work-items/RE-005-node115-action-named-wire/governance-category-field/target.log"
        );
        let mut checked = 0;
        for row in log
            .lines()
            .filter(|row| row.as_bytes().get(1) == Some(&b' '))
        {
            let mut fields = row.split_whitespace();
            let tag = fields.next().unwrap().parse().unwrap();
            let mode = fields.next().unwrap().parse().unwrap();
            let wire = decode_hex(fields.next().unwrap());
            for room in 0..=25 {
                let mut out = Vec::with_capacity(3 + room);
                out.extend_from_slice(b"xyz");
                append_category_field(&mut out, mode, ProposalCategory::from_tag(tag).unwrap());
                assert_eq!(&out[..3], b"xyz");
                assert_eq!(out[3..], wire, "{tag} {mode} {room}");
                checked += 1;
            }
        }
        assert_eq!(checked, 416);
    }

    fn expected_tag(cell: &str) -> Option<u8> {
        cell.strip_prefix("ok:0x").map(|value| {
            let result = u16::from_str_radix(value, 16).unwrap();
            if result == 0x9 || result >= 0x100 {
                (result >> 8) as u8
            } else {
                result as u8
            }
        })
    }

    #[test]
    fn serializers_match_all_saved_target_cases() {
        let mut checked = 0;
        for line in SERIALIZERS.lines().skip(1) {
            let fields: Vec<_> = line.split('\t').collect();
            let tag: u8 = fields[2].parse().unwrap();
            let actual = match fields[1] {
                "vote" => Some(encode_vote(tag)),
                "category" => encode_category(tag),
                other => panic!("unknown codec {other}"),
            };
            assert_eq!(
                actual.unwrap(),
                decode_hex(fields[5]),
                "serializer case {checked}"
            );
            checked += 1;
        }
        assert_eq!(checked, 2_188);
    }

    #[test]
    fn all_eighteen_visitors_match_saved_target_cases() {
        let mut rows = 0;
        for line in VISITORS.lines().skip(1) {
            let fields: Vec<_> = line.split('\t').collect();
            let input = if fields[0] == "-" {
                Vec::new()
            } else {
                decode_hex(fields[0])
            };
            for (visitor, cell) in fields[2..20].iter().enumerate() {
                let expected = expected_tag(cell);
                let actual = if visitor < 8 {
                    visit_vote(&input).map(|value| value as u8)
                } else {
                    visit_category(&input).map(|value| value as u8)
                };
                assert_eq!(actual, expected, "visitor cell {rows}:{visitor}");
            }
            rows += 1;
        }
        assert_eq!(rows, 3_252);
    }

    #[test]
    fn vote_dispatch_is_total_but_category_jump_table_is_bounded() {
        assert_eq!(VoteChoice::from_tag(255), VoteChoice::Abstain);
        assert_eq!(
            encode_vote(255),
            vec![0xa7, b'a', b'b', b's', b't', b'a', b'i', b'n']
        );
        assert!(encode_category(4).is_none());
        assert_eq!(visit_vote(b"Yes"), None);
        assert_eq!(visit_category(b"ecosystem "), None);
        assert_eq!(visit_vote(&[b'y', b'e', 0xff]), None);
    }
}

#[test]
fn quorum_success_preserves_previous_error_words() {
    let mut status = [0; 3];
    let mut out = Vec::new();
    write_quorum_status(&mut status, &mut out, 255, 128, |_, _| [1, 42]);
    assert_eq!(status, [1 << 63, 1, 42]);
    assert_eq!(out, b"\xa6quorum");
    write_quorum_status(&mut status, &mut out, 0, 128, |buf, n| {
        append_uint(buf, n);
        [2, 99]
    });
    assert_eq!(status, [(1 << 63) + 4, 1, 42]);
    assert_eq!(out, b"\xa6quorum\xcc\x80");
}
