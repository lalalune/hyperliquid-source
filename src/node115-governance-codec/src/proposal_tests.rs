use super::*;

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
            choice: crate::VoteChoice::from_tag(f.next().unwrap().parse().unwrap()),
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

#[test]
fn votes_match_target_through_proposal() {
    use std::collections::VecDeque;
    fn ring(cap: usize, head: usize, len: usize) -> VecDeque<Vote> {
        let mut slots = VecDeque::with_capacity(cap);
        for i in 0..cap {
            slots.push_back(Vote {
                voter: [255 - i as u8; 20],
                choice: crate::VoteChoice::from_tag((i % 3) as u8),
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
                    (crate::VoteChoice::from_tag(i % 3), 127 + u64::from(i)),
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

#[test]
fn end_matches_calendar_and_proposal_wires() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-end/target.log"
    );
    let proposal = Proposal {
        title: "",
        description: "",
        proposer: std::array::from_fn(|i| i as u8),
        quorum: 0,
        category: ProposalCategory::Accelerated,
    };
    let mut counts = [0; 3];
    let years = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-years/target.log"
    );
    for line in log.lines().chain(years.lines()) {
        let f: Vec<_> = line.split_whitespace().collect();
        let mut out = Vec::new();
        match f[0] {
            "day" => {
                ProposalEnd::from_words(f[1].parse().unwrap(), 0, 0)
                    .unwrap()
                    .append(&mut out);
                assert_eq!(&out[1..11], f[2].as_bytes());
                counts[0] += 1;
            }
            "wire" | "fault" => {
                let end = ProposalEnd::from_words(
                    f[2].parse().unwrap(),
                    f[3].parse().unwrap(),
                    f[4].parse().unwrap(),
                )
                .unwrap();
                let fail = f[0] == "fault";
                let result = proposal.append_with_votes(
                    &mut out,
                    f[1] == "1",
                    |buf| {
                        if fail {
                            return Err(());
                        }
                        end.append(buf);
                        Ok(())
                    },
                    &Default::default(),
                );
                assert_eq!(result.is_err(), fail);
                let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(hex, f[5]);
                counts[1 + usize::from(fail)] += 1;
            }
            _ => {}
        }
    }
    assert_eq!(counts, [731, 138, 138]);
    for (date, seconds, nanos) in [
        (0, 0, 0),
        (366 * 16 + 8, 0, 0),
        (10000 << 13, 0, 0),
        (16, 86400, 0),
        (16, 59, 2_000_000_000),
        (16, 0, 1_000_000_000),
    ] {
        assert!(ProposalEnd::from_words(date, seconds, nanos).is_none());
    }
}

#[test]
fn deep_vote_errors_stop_the_proposal() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-deep-errors/target.log"
    );
    let proposal = Proposal {
        title: "",
        description: "",
        proposer: std::array::from_fn(|i| i as u8),
        quorum: 0,
        category: ProposalCategory::Accelerated,
    };
    let end = ProposalEnd::from_words((2024 << 13) + 60 * 16 + 1, 86399, 1).unwrap();
    let mut full = ["", ""];
    let mut counts = [0; 2];
    for line in log.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if !matches!(f[0], "wire" | "fault") {
            continue;
        }
        let mode = usize::from(f[1] == "1");
        let named = mode == 1;
        let fault = f[0] == "fault";
        let failure =
            fault.then(|| 2 * f[2].parse::<usize>().unwrap() + f[3].parse::<usize>().unwrap());
        let mut out = b"abc".to_vec();
        let mut calls = 0;
        let mut visited = 0;
        let votes = (0u8..71).map(|i| {
            visited += 1;
            Vote {
                voter: [i; 20],
                choice: crate::VoteChoice::from_tag(i % 3),
                weight: 127 + u64::from(i),
            }
        });
        let result = proposal.append(
            &mut out,
            named,
            |buf| {
                end.append(buf);
                Ok(())
            },
            |buf| {
                try_append_votes(buf, named, votes, |buf, field| {
                    let index = calls;
                    calls += 1;
                    if Some(index) == failure {
                        return Err((1u64, 0x1234u64));
                    }
                    field.append(buf);
                    Ok(())
                })
            },
        );
        assert_eq!(&out[..3], b"abc");
        let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
        if let Some(index) = failure {
            let (tag, data) = result.unwrap_err();
            let status: String = [1u64 << 63, tag, data]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(status, f[5]);
            assert_eq!((calls, visited), (index + 1, index / 2 + 1));
            assert_eq!(hex, &full[mode][..2 * f[4].parse::<usize>().unwrap()]);
        } else {
            result.unwrap();
            full[mode] = f[2];
            assert_eq!(hex, full[mode]);
            assert_eq!((calls, visited), (142, 71));
        }
        counts[usize::from(fault)] += 1;
    }
    assert_eq!(counts, [2, 44]);
}

#[test]
fn direct_helper_stops_match_proposal_caller() {
    use ProposalField::*;
    let log=include_str!("../../../research/work-items/RE-005-node115-action-named-wire/proposal-helper-errors/target.log");
    let mut full = "";
    let mut count = 0;
    for line in log.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f[0] == "wire" {
            full = f[3];
            continue;
        }
        if f[0] != "stop" {
            continue;
        }
        let named = f[1] == "1";
        let title = "T".repeat(f[2].parse().unwrap());
        let proposal = Proposal {
            title: &title,
            description: "xyz",
            proposer: std::array::from_fn(|i| i as u8),
            quorum: u64::MAX,
            category: ProposalCategory::Electoral,
        };
        let stop: usize = f[3].parse().unwrap();
        let mut calls = 0;
        let mut check = |callee: &str| {
            calls += 1;
            if calls == stop {
                assert_eq!(callee, f[4]);
                return Err([1u64 << 63, 1, 0x1234]);
            }
            Ok(())
        };
        let check = std::cell::RefCell::new(&mut check);
        let mut out = b"abc".to_vec();
        let status: [u64; 3] = proposal
            .try_append(
                &mut out,
                named,
                |buf| {
                    check.borrow_mut()("0x226cf70")?;
                    buf.push(0xc0);
                    Ok(())
                },
                |buf| {
                    check.borrow_mut()("0x2d57390")?;
                    buf.push(0x90);
                    Ok(())
                },
                |buf, field| {
                    check.borrow_mut()(match field {
                        Title(_) | Description(_) | VotesKey | ProposerKey => "0x25e8bf0",
                        Proposer(_) => "0x24a5850",
                        Quorum(_) => "0x2459ba0",
                        Category(_) => "0x245a590",
                    })?;
                    field.append(buf, named);
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(calls, stop);
        assert_eq!(&out[..3], b"abc");
        let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, &full[..2 * f[5].parse::<usize>().unwrap()]);
        let error: String = status
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(error, f[6]);
        count += 1;
    }
    assert_eq!(count, 80);
}

#[test]
fn proposal_inner_stops_retain_inline_keys() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/proposal-tail/target.log"
    );
    let mut cases = 0;
    let mut stops = 0;
    let mut named = false;
    let mut wire = "";
    let mut proposal = Proposal {
        title: &"T".repeat(32),
        description: "xyz",
        proposer: std::array::from_fn(|i| i as u8),
        quorum: 0,
        category: ProposalCategory::Accelerated,
    };
    for line in log.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        let failure = match f[0] {
            "wire" => {
                cases += 1;
                named = f[1] == "1";
                proposal.category = ProposalCategory::from_tag(f[2].parse().unwrap()).unwrap();
                proposal.quorum = f[3].parse().unwrap();
                wire = f[4];
                None
            }
            "stop" => {
                stops += 1;
                Some(f[1].parse::<usize>().unwrap())
            }
            _ => continue,
        };
        let mut out = b"abc".to_vec();
        let mut calls = 0;
        let mut category = false;
        let result = proposal.try_append(
            &mut out,
            named,
            |buf| {
                buf.push(0xc0);
                Ok(())
            },
            |buf| {
                buf.push(0x90);
                Ok(())
            },
            |buf, field| {
                category |= matches!(field, ProposalField::Category(_));
                field.try_append(buf, named, |buf, value| {
                    calls += 1;
                    if Some(calls) == failure {
                        let site = match value {
                            ProposalValue::Text(_) => "0x25e8bf0",
                            ProposalValue::Unsigned(_) => "0x25e9f10",
                        };
                        assert_eq!(site, f[2]);
                        return Err(f[4]);
                    }
                    value.append(buf);
                    Ok(())
                })
            },
        );
        assert_eq!(&out[..3], b"abc");
        let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(category, failure.is_none());
        if let Some(index) = failure {
            assert_eq!(
                result,
                Err("000000000000008001000000000000003412000000000000")
            );
            assert_eq!(calls, index);
            assert_eq!(hex, &wire[..2 * f[3].parse::<usize>().unwrap()]);
        } else {
            result.unwrap();
            assert_eq!(calls, if named { 6 } else { 4 });
            assert_eq!(hex, wire);
        }
    }
    assert_eq!((cases, stops), (20, 100));
}

#[test]
fn proposal_value_stream_matches_wrapped_votes_and_leap_second() {
    let log=include_str!("../../../research/work-items/RE-005-node115-action-named-wire/proposal-value-stream/target.log");
    let proposal = Proposal {
        title: &"T".repeat(32),
        description: "proposal",
        proposer: std::array::from_fn(|i| i as u8),
        quorum: 1 << 32,
        category: ProposalCategory::Ecosystem,
    };
    let end =
        ProposalEnd::from_words(((-10000i32 << 13) + 24) as u32, 86399, 1_000_000_001).unwrap();
    let mut totals = [0; 2];
    for block in log.split("\nwire ").skip(1) {
        let mut lines = block.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        let named = header[0] == "1";
        let count = header[1].parse::<usize>().unwrap();
        let trace: Vec<Vec<_>> = lines
            .take_while(|line| line.starts_with("stop "))
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(trace.len(), 5 + 2 * usize::from(named) + 2 * count);
        for stop in 0..=trace.len() {
            let mut out = b"abc".to_vec();
            let mut calls = 0;
            let mut visited = 0;
            let votes = (0..count).map(|j| {
                visited += 1;
                let i = ((15 + j) % 17) as u8;
                Vote {
                    voter: [255 - i; 20],
                    choice: crate::VoteChoice::from_tag(i % 3),
                    weight: 127 + u64::from(i),
                }
            });
            let result = proposal.try_append_values(&mut out, named, end, votes, |buf, value| {
                let row = &trace[calls];
                calls += 1;
                assert_eq!(calls, row[1].parse::<usize>().unwrap());
                assert_eq!(buf.len() - 3, row[3].parse::<usize>().unwrap());
                let arg = match value {
                    ProposalValue::Text(s) => format!(
                        "s{}",
                        s.bytes().map(|b| format!("{b:02x}")).collect::<String>()
                    ),
                    ProposalValue::Unsigned(n) => format!("u{n}"),
                };
                assert_eq!(arg, row[2]);
                if calls == stop {
                    return Err(row[4]);
                }
                value.append(buf);
                Ok(())
            });
            let length = if stop == 0 {
                result.unwrap();
                assert_eq!((calls, visited), (trace.len(), count));
                header[2].len()
            } else {
                assert_eq!(
                    result,
                    Err("000000000000008001000000000000003412000000000000")
                );
                let pair_calls = stop.saturating_sub(3 + usize::from(named)).min(2 * count);
                assert_eq!((calls, visited), (stop, pair_calls.div_ceil(2)));
                2 * trace[stop - 1][3].parse::<usize>().unwrap()
            };
            assert_eq!(&out[..3], b"abc");
            let hex: String = out[3..].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, &header[2][..length]);
            totals[usize::from(stop != 0)] += 1;
        }
    }
    assert_eq!(totals, [8, 184]);
}
