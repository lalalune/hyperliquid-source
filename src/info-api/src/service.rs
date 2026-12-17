//! Rules the `/info` service body applies around its queries, from the matched future body
//! `0x29738e0..0x2977559` (node #115, RE-015-node115-info-api-identity-batch-11).
//!
//! Most of the 55 arms only forward their arguments to one query. This module holds the arms that
//! decide something themselves.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::named_request::NAME_TOO_LONG_TAG;
use crate::save_l4_snapshots::name_is_accepted;

/// Log text at `0x43596f`; the peer address follows it.
pub const SNAPSHOT_SKIPPED_PREFIX: &str =
    "not writing snapshot to file because request was not from localhost: ";

/// True for `127.0.0.1` and `::1` only (`cmp DWORD PTR [rbx+0xb5], 0x100007f` at `0x2976aaf`).
/// Other loopback addresses and IPv4-mapped ones do not count.
#[must_use]
pub fn is_localhost(peer: IpAddr) -> bool {
    peer == IpAddr::V4(Ipv4Addr::LOCALHOST) || peer == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

/// Serves `fileSnapshot`. A request from another host writes nothing and is logged, but its reply is
/// the same as after a write. `Err` holds the error tag of an output path over 100 bytes, which is
/// checked only for local requests.
pub fn file_snapshot(
    peer: IpAddr,
    out_path: String,
    write: impl FnOnce(String),
    log: impl FnOnce(String),
) -> Result<(), u16> {
    if !is_localhost(peer) {
        log(format!("{SNAPSHOT_SKIPPED_PREFIX}{peer}"));
    } else if name_is_accepted(&out_path) {
        write(out_path);
    } else {
        return Err(NAME_TOO_LONG_TAG);
    }
    Ok(())
}

/// Reply of `settledQuestion`: a record that holds no question is reported as no record.
#[must_use]
pub fn settled_question<Q>(record: Option<Option<Q>>) -> Option<Q> {
    record.flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(peer: &str, path: String) -> (Result<(), u16>, Option<String>, Option<String>) {
        let (mut written, mut logged) = (None, None);
        let reply = file_snapshot(
            peer.parse().unwrap(),
            path,
            |path| written = Some(path),
            |line| logged = Some(line),
        );
        (reply, written, logged)
    }

    #[test]
    fn only_the_two_localhost_addresses_write() {
        for peer in ["127.0.0.1", "::1"] {
            assert_eq!(run(peer, "a".into()), (Ok(()), Some("a".into()), None));
        }
        for peer in [
            "127.0.0.2",
            "10.0.0.5",
            "0.0.0.0",
            "::",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            let line = format!(
                "not writing snapshot to file because request was not from localhost: {peer}"
            );
            assert_eq!(run(peer, "a".into()), (Ok(()), None, Some(line)));
        }
    }

    #[test]
    fn long_paths_fail_only_for_local_requests() {
        assert_eq!(run("::1", "x".repeat(100)).0, Ok(()));
        assert_eq!(run("::1", "x".repeat(101)), (Err(344), None, None));
        assert_eq!(run("10.0.0.5", "x".repeat(101)).0, Ok(()));
    }

    #[test]
    fn a_record_without_a_question_is_none() {
        assert_eq!(settled_question(Some(Some(7))), Some(7));
        assert_eq!(settled_question::<u8>(Some(None)), None);
        assert_eq!(settled_question::<u8>(None), None);
    }
}
