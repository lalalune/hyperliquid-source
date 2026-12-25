//! `check-reachability` given a #115 `abci_state` file frames it and stops
//! before reachability (`RE-012-i11358-state-file-framing`), reading its
//! scalar Exchange fields as #115 does (`RE-012-i11358-state-file-scalars`)
//! its Time fields (`RE-012-i11358-state-file-times`) and its guard records
//! (`RE-012-i11358-state-file-guards`) and its gas auctions
//! (`RE-012-i11358-state-file-gas-auctions`) and seven more records and
//! addresses (`RE-012-i11358-state-file-small-records`) and five
//! address-keyed maps (`RE-012-i11358-state-file-address-maps`), four
//! trackers (`RE-012-i11358-state-file-trackers`), four account fields
//! (`RE-012-i11358-state-file-accounts`), the priority and signature
//! trackers (`RE-012-i11358-state-file-votes`) and `msc`
//! (`RE-012-i11358-state-file-misc`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};

const FIXTURE: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-closure/named-checkpoint/index-values.rmp"
);

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hl-state-file-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn check(dir: &Path, name: &str, bytes: &[u8]) -> (Option<i32>, String, String) {
    fs::write(dir.join(name), bytes).unwrap();
    // INFERRED #115 RE-012-peer-ingress. Keep the emulator's HOME cache
    // separate so the assertion on every sibling of the input stays exact.
    let home = Dir::new(&format!("home-{}", dir.file_name().unwrap().to_string_lossy()));
    let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(dir)
        .env("HOME", &home.0)
        .args(["--chain", "Mainnet", "check-reachability", name])
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

#[test]
fn writer_fixture_is_framed_and_then_refused() {
    let dir = Dir::new("fixture");
    let (code, stdout, stderr) = check(&dir.0, "abci_state.rmp", FIXTURE);
    assert_eq!(code, Some(4));
    assert!(
        stdout.contains(
            "#115 state framed: bytes=1234 exchange=map fields=58/58 locus=map fields=16/16 ignored_keys=1 defaulted=none chain=unread trailing=0 scalars=refused:spot_disabled:invalid_type:unsigned:38"
        ),
        "{stdout}"
    );
    assert!(
        stderr.contains("value codecs are not reconstructed"),
        "{stderr}"
    );
    // Nothing is written next to the input.
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["abci_state.rmp"]);
}

#[test]
fn chain_is_read_from_locus() {
    let dir = Dir::new("chain");
    let bytes = encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Locus { index: 5, .. } => out.extend_from_slice(b"\xa7Mainnet"),
            _ => out.push(0xc0),
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    let (code, stdout, _) = check(&dir.0, "state.RMP", &bytes);
    assert_eq!(code, Some(4));
    // nil is None for the three Option arms and refused by the first other arm.
    assert!(
        stdout.contains("chain=Mainnet trailing=0 scalars=refused:max_order_distance_from_anchor:invalid_type:unit"),
        "{stdout}"
    );
}

#[test]
fn json_names_and_corrupt_files_fail_without_framing() {
    let dir = Dir::new("bad");
    let (code, stdout, stderr) = check(&dir.0, "abci_state.json", FIXTURE);
    assert_eq!(code, Some(4));
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("JSON state reader is not reconstructed"),
        "{stderr}"
    );
    let (code, stdout, stderr) = check(&dir.0, "cut.rmp", &FIXTURE[..FIXTURE.len() - 1]);
    assert_eq!(code, Some(4));
    assert!(stdout.is_empty());
    assert!(stderr.contains("check-reachability failed"), "{stderr}");
    let mut dup = FIXTURE.to_vec();
    // Rename `perp_dexs` to `c_staking`, another nine-byte field name.
    let at = dup.windows(9).position(|w| w == b"perp_dexs").unwrap();
    dup[at..at + 9].copy_from_slice(b"c_staking");
    let (code, _, stderr) = check(&dir.0, "dup.rmp", &dup);
    assert_eq!(code, Some(4));
    assert!(stderr.contains("duplicate field `c_staking`"), "{stderr}");
}

/// Rename one fixstr key of the fixture to an unknown name of equal length.
fn renamed(key: &[u8], to: &[u8]) -> Vec<u8> {
    let mut bytes = FIXTURE.to_vec();
    let mut needle = vec![0xa0 | key.len() as u8];
    needle.extend_from_slice(key);
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
        + 1;
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}

#[test]
fn absent_fields_are_defaulted_or_rejected_as_115_does() {
    let dir = Dir::new("absent");
    let (code, stdout, _) = check(&dir.0, "vtg.rmp", &renamed(b"vtg", b"xtg"));
    assert_eq!(code, Some(4));
    assert!(
        stdout.contains("ignored_keys=2 defaulted=vtg chain"),
        "{stdout}"
    );
    let (code, stdout, _) = check(&dir.0, "uar.rmp", &renamed(b"uaR", b"xaR"));
    assert_eq!(code, Some(4));
    assert!(
        stdout.contains("locus=map fields=15/16 ignored_keys=2 defaulted=uaR"),
        "{stdout}"
    );
    let (code, stdout, stderr) = check(&dir.0, "pvs.rmp", &renamed(b"pvs", b"xvs"));
    assert_eq!(code, Some(4));
    assert!(stdout.is_empty());
    assert!(stderr.contains("missing field `pvs`"), "{stderr}");
}

#[test]
fn scalar_fields_are_read_as_115_does() {
    let dir = Dir::new("scalars");
    let state = |bool_value: u8| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange {
                    slot: 23 | 38 | 46 | 50,
                    ..
                } => out.push(bool_value),
                CheckpointField::Exchange {
                    slot: 13 | 26 | 37, ..
                } => out.push(0xc0),
                _ => out.push(0x07),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(0xc3));
    assert_eq!(code, Some(4));
    assert!(stdout.contains("trailing=0 scalars=12/12"), "{stdout}");
    let (code, stdout, _) = check(&dir.0, "nil.rmp", &state(0xc0));
    assert_eq!(code, Some(4));
    assert!(
        stdout.contains("scalars=refused:spot_disabled:invalid_type:unit"),
        "{stdout}"
    );
}

#[test]
fn time_fields_are_read_as_115_does() {
    let dir = Dir::new("times");
    let state = |text: &str| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange {
                    slot: 15 | 16 | 45, ..
                } => {
                    out.push(0xa0 | text.len() as u8);
                    out.extend_from_slice(text.as_bytes());
                }
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state("2024-01-02T03:04:05.678"));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" times=3/3"), "{stdout}");
    // `t` is not the `T` literal; a 30th of February is out of range.
    let (_, stdout, _) = check(&dir.0, "t.rmp", &state("2024-01-02t03:04:05"));
    assert!(
        stdout.contains(" times=refused:last_hlp_cancel_time:parse:invalid"),
        "{stdout}"
    );
    let (_, stdout, _) = check(&dir.0, "feb.rmp", &state("2024-02-30T00:00:00"));
    assert!(
        stdout.contains(" times=refused:last_hlp_cancel_time:parse:out_of_range"),
        "{stdout}"
    );
}

#[test]
fn guard_fields_are_read_as_115_does() {
    let dir = Dir::new("guards");
    let state = |bucket: &[u8], err_dur: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange {
                    slot: 4 | 5 | 14 | 20 | 33 | 43,
                    ..
                } => out.extend_from_slice(bucket),
                CheckpointField::Exchange { slot: 11, .. } => out.extend_from_slice(err_dur),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    // [last_bucket 5, bucket_millis 1000] and [err_duration 5, None, None]
    let (code, stdout, _) = check(
        &dir.0,
        "ok.rmp",
        &state(&[0x92, 0x05, 0xcd, 0x03, 0xe8], &[0x93, 0x05, 0xc0, 0xc0]),
    );
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" guards=7/7"), "{stdout}");
    // bucket_millis 0 is refused (a non-zero u64 in #115)
    let (_, stdout, _) = check(
        &dir.0,
        "zero.rmp",
        &state(&[0x92, 0x05, 0x00], &[0x93, 0x05, 0xc0, 0xc0]),
    );
    assert!(
        stdout.contains(" guards=refused:funding_distribute_guard:invalid_value:unsigned:0"),
        "{stdout}"
    );
    // a negative err_duration is not a Duration
    let (_, stdout, _) = check(
        &dir.0,
        "neg.rmp",
        &state(&[0x92, 0x05, 0x01], &[0x93, 0xff, 0xc0, 0xc0]),
    );
    assert!(
        stdout.contains(" guards=refused:funding_err_dur_guard:custom:invalid Duration"),
        "{stdout}"
    );
}

#[test]
fn gas_auction_fields_are_read_as_115_does() {
    let dir = Dir::new("auctions");
    let state = |auction: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange {
                    slot: 28 | 29 | 30, ..
                } => out.extend_from_slice(auction),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    // [[last_bucket 5, bucket_millis 1000], start 100, end None, token 3, ratio 10, min 20]
    let ok = [
        0x96, 0x92, 0x05, 0xcd, 0x03, 0xe8, 0x64, 0xc0, 0x03, 0x0a, 0x14,
    ];
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(&ok));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" auctions=3/3"), "{stdout}");
    // nil is None, still a value read
    let (_, stdout, _) = check(&dir.0, "nil.rmp", &state(&[0xc0]));
    assert!(stdout.contains(" auctions=3/3"), "{stdout}");
    // the ratio is a non-zero u64 in #115
    let mut zero = ok;
    zero[9] = 0x00;
    let (_, stdout, _) = check(&dir.0, "zero.rmp", &state(&zero));
    assert!(
        stdout.contains(" auctions=refused:register_token_gas_auction:invalid_value:unsigned:0"),
        "{stdout}"
    );
    // a negative Wei is refused by the WeiPriv visitor
    let mut neg = ok;
    neg[6] = 0xff;
    let (_, stdout, _) = check(&dir.0, "neg.rmp", &state(&neg));
    assert!(
        stdout.contains(" auctions=refused:register_token_gas_auction:wei_i64:-1"),
        "{stdout}"
    );
}

#[test]
fn record_and_address_fields_are_read_as_115_does() {
    let dir = Dir::new("records");
    let state = |hil: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                // one bin address in each set
                CheckpointField::Exchange { slot: 7 | 44, .. } => {
                    out.extend_from_slice(&[0x91, 0xc4, 20]);
                    out.extend_from_slice(&[0x11; 20]);
                }
                CheckpointField::Exchange { slot: 27, .. } => out.extend_from_slice(&[0x92, 1, 2]),
                CheckpointField::Exchange { slot: 42, .. } => {
                    out.extend_from_slice(&[0x96, 1, 2, 3, 4, 5, 6])
                }
                CheckpointField::Exchange { slot: 47, .. } => out.push(7),
                CheckpointField::Exchange { slot: 51, .. } => out.extend_from_slice(hil),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    // [mode "x", half_life None]: the last two hil elements have defaults
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(&[0x92, 0xa1, b'x', 0xc0]));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" records=7/7"), "{stdout}");
    // half_life has none
    let (_, stdout, _) = check(&dir.0, "short.rmp", &state(&[0x91, 0xa1, b'x']));
    assert!(
        stdout.contains(" records=refused:hil:invalid_length:1"),
        "{stdout}"
    );
    let (_, stdout, _) = check(&dir.0, "mode.rmp", &state(&[0x92, 0xa1, b'y', 0xc0]));
    assert!(
        stdout.contains(" records=refused:hil:unknown_variant"),
        "{stdout}"
    );
}

#[test]
fn address_keyed_maps_are_read_as_115_does() {
    let dir = Dir::new("maps");
    let state = |names: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot: 19, .. } => out.extend_from_slice(names),
                CheckpointField::Exchange {
                    slot: 21 | 34 | 40 | 49,
                    ..
                } => out.push(0x80),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let entry = |b: u8| [&[0xc4, 20][..], &[b; 20], b"\xa1n"].concat();
    let ok = [&[0x82][..], &entry(2), &entry(1)].concat();
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(&ok));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" maps=5/5"), "{stdout}");
    // a repeated address
    let twice = [&[0x82][..], &entry(1), &entry(1)].concat();
    let (_, stdout, _) = check(&dir.0, "twice.rmp", &state(&twice));
    assert!(
        stdout.contains(" maps=refused:user_to_display_name:custom:duplicate key"),
        "{stdout}"
    );
}

#[test]
fn trackers_are_read_as_115_does() {
    let dir = Dir::new("trackers");
    let state = |signers: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot: 22, .. } => out.extend_from_slice(&[0x91, 0x80]),
                CheckpointField::Exchange { slot: 35, .. } => out.extend_from_slice(signers),
                CheckpointField::Exchange { slot: 36, .. } => out.push(0x80),
                CheckpointField::Exchange { slot: 52, .. } => out.push(0x90),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(&[0x91, 0x80]));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" trackers=4/4"), "{stdout}");
    assert!(stdout.contains(" multi_sig_users=0"), "{stdout}");
    // user_to_multi_sig_signers has no default
    let (_, stdout, _) = check(&dir.0, "bare.rmp", &state(&[0x80]));
    assert!(
        stdout.contains(
            " trackers=refused:multi_sig_tracker:missing_field:user_to_multi_sig_signers"
        ),
        "{stdout}"
    );
    assert!(stdout.contains(" multi_sig_users=unread"), "{stdout}");

    // Two accounts, one with the snake-case member name (0x33a58f8) and one
    // with a threshold above its member count, which #115 does not check.
    let address = |b: u8| [[0xc4, 0x14].as_slice(), &[b; 20]].concat();
    let mut two = vec![0x91, 0x82];
    two.extend(address(1));
    two.extend([0x82, 0xb0]);
    two.extend(b"authorized_users");
    two.push(0x91);
    two.extend(address(3));
    two.push(0xa9);
    two.extend(b"threshold");
    two.push(0x01);
    two.extend(address(2));
    two.extend([0x92, 0x90, 0x05]);
    let (_, stdout, _) = check(&dir.0, "two.rmp", &state(&two));
    assert!(stdout.contains(" trackers=4/4"), "{stdout}");
    assert!(stdout.contains(" multi_sig_users=2"), "{stdout}");
}

/// Locus `ust` (reader 0x30afe30, `RE-012-i11358-state-file-locus-ust`): an
/// array of `[address, row]` pairs; a repeated address is refused.
#[test]
fn locus_ust_rows_are_read_as_115_does() {
    let dir = Dir::new("locus-ust");
    let state = |ust: &[u8]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Locus { index: 4, .. } => out.extend_from_slice(ust),
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "empty.rmp", &state(&[0x90]));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" locus_ust=0"), "{stdout}");
    let (_, stdout, _) = check(&dir.0, "nil.rmp", &state(&[0xc0]));
    assert!(
        stdout.contains(" locus_ust=refused:ust:invalid_type:unit"),
        "{stdout}"
    );

    // [address, row] with the row as a map (`R` = 5, `a` = "u") and as an array
    let pair = |b: u8, row: &[u8]| [&[0x92, 0xc4, 0x14][..], &[b; 20], row].concat();
    let rows = |pairs: &[Vec<u8>]| [vec![0x90 | pairs.len() as u8], pairs.concat()].concat();
    let first = pair(1, &[0x82, 0xa1, b'R', 0x05, 0xa1, b'a', 0xa1, b'u']);
    let second = pair(2, &[0x92, 0x01, 0x02]);
    let (_, stdout, _) = check(&dir.0, "two.rmp", &state(&rows(&[first.clone(), second])));
    assert!(stdout.contains(" locus_ust=2"), "{stdout}");
    let (_, stdout, _) = check(&dir.0, "repeat.rmp", &state(&rows(&[first.clone(), first])));
    assert!(
        stdout.contains(" locus_ust=refused:ust:custom:duplicate key"),
        "{stdout}"
    );
}

#[test]
fn account_fields_are_read_as_115_does() {
    let dir = Dir::new("accounts");
    // one address with the given two nonces
    let state = |nonces: [u8; 2]| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot: 3, .. } => {
                    out.extend_from_slice(&[0x94, 0x90, 0x90, 0x90, 0x91, 0x92, 0xc4, 20]);
                    out.extend_from_slice(&[7; 20]);
                    out.push(0x92);
                    out.extend_from_slice(&nonces);
                }
                CheckpointField::Exchange { slot: 6, .. } => {
                    out.extend_from_slice(&[0x92, 0x90, 0x90]);
                }
                CheckpointField::Exchange { slot: 18, .. } => {
                    out.extend_from_slice(&[0x93, 0x90, 0x80, 0x80]);
                }
                CheckpointField::Exchange { slot: 48, .. } => {
                    out.extend_from_slice(&[0x91, 0x93, 0x80, 0xc0, 0x92, 5, 6]);
                }
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state([5, 6]));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" accounts=4/4"), "{stdout}");
    // #115 panics on a repeated nonce; the node reports it and goes on
    let (code, stdout, _) = check(&dir.0, "twice.rmp", &state([6, 6]));
    assert_eq!(code, Some(4));
    assert!(
        stdout.contains(" accounts=refused:agent_tracker:panic:nonce invariant"),
        "{stdout}"
    );
}

#[test]
fn priority_and_signature_trackers_are_read_as_115_does() {
    let dir = Dir::new("votes");
    // [[name, [q, i], heights], quorums, highest height, times, adu]
    let tracker = |name: &[u8], q: u8| {
        let mut out = vec![0x95, 0x93, 0xa0 | name.len() as u8];
        out.extend_from_slice(name);
        out.extend_from_slice(&[0x92, q, 2, 0x90, 0x90, 9, 0x90, 1]);
        out
    };
    let state = |q: u8| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot: 53, .. } => out.push(0x80),
                CheckpointField::Exchange { slot: 56, .. } => {
                    out.extend_from_slice(&tracker(b"l1", 1));
                }
                CheckpointField::Exchange { slot: 57, .. } => {
                    out.extend_from_slice(&tracker(b"app", q));
                }
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(1));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" votes=3/3"), "{stdout}");
    let (_, stdout, _) = check(&dir.0, "bad.rmp", &state(0xc0));
    assert!(
        stdout.contains(" votes=refused:advt:invalid_type:unit"),
        "{stdout}"
    );
}

#[test]
fn msc_is_read_as_115_does() {
    let dir = Dir::new("misc");
    // [accounts, [[prices; 3], source]]; the ten other fields have defaults
    let state = |source: u8| {
        encode_named_checkpoint(|field, out| {
            match field {
                CheckpointField::Exchange { slot: 58, .. } => {
                    out.extend_from_slice(&[0x92, 0x90, 0x92, 0x93, 0x90, 0x90, 0x90, source]);
                }
                _ => out.push(0xc0),
            }
            Ok::<(), ()>(())
        })
        .unwrap()
    };
    let (code, stdout, _) = check(&dir.0, "ok.rmp", &state(1));
    assert_eq!(code, Some(4));
    assert!(stdout.contains(" misc=1/1"), "{stdout}");
    let (_, stdout, _) = check(&dir.0, "bad.rmp", &state(2));
    assert!(
        stdout.contains(" misc=refused:msc:invalid_value:unsigned:2"),
        "{stdout}"
    );
}
