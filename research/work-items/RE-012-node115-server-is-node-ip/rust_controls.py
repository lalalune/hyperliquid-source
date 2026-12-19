#!/usr/bin/env python3
"""RE-012 #3911: Rust corruption controls for net_utils::tcp::admission::server_is_node_ip.

Each control rewrites the predicate's body in src/net-utils/src/tcp/admission.rs, runs the
target-vector test tcp::admission::node_ip_vectors (which reads vectors.tsv of this packet) and
must make it fail. The unmodified source must pass first. The file is restored after every
control, also on error. Writes rust-controls.log; --check compares the fresh result with the
retained log instead.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src" / "net-utils"
SOURCE = CRATE / "src" / "tcp" / "admission.rs"
COMMAND = ["cargo", "test", "--offline", "--features", "async-tcp", "--lib", "tcp::admission::node_ip_vectors"]

BODY = "table.into_iter().any(|(_, ip)| *ip == peer)"
CONTROLS = [
    ("compares_key_tail", "table.into_iter().any(|(key, _)| key[16..] == peer.octets())"),
    ("reversed_octets", "table.into_iter().any(|(_, ip)| u32::from(*ip).swap_bytes() == u32::from(peer))"),
    ("all_instead_of_any", "table.into_iter().all(|(_, ip)| *ip == peer)"),
    ("first_entry_only", "table.into_iter().take(1).any(|(_, ip)| *ip == peer)"),
    # Round-2 review: the first two survived the original 40 rows (no loopback query, no live
    # 0.0.0.0 value). Arm 1 exempts only exactly 127.0.0.1 before the call (0x2afa760), so the
    # predicate itself must treat every other address, loopback or unspecified, as a plain value.
    ("loopback_peer_trusted", "peer.is_loopback() || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("unspecified_value_matches", "table.into_iter().any(|(_, ip)| *ip == peer || ip.is_unspecified())"),
    ("localhost_exempt_in_predicate", "peer == Ipv4Addr::LOCALHOST || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("unspecified_peer_matches", "peer.is_unspecified() || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("exactly_one_match", "table.into_iter().filter(|(_, ip)| *ip == peer).count() == 1"),
    # Round-3 review: the 58 rows of round 2 had hits only for documentation queries, so these
    # "never matches" edits survived. The closure answers AL 1 whenever a live value equals the
    # query, whatever its address class (rows 59..94).
    ("loopback_peer_never_matches", "!peer.is_loopback() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("localhost_never_matches", "peer != Ipv4Addr::LOCALHOST && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("unspecified_value_never_matches", "table.into_iter().any(|(_, ip)| *ip == peer && !ip.is_unspecified())"),
    ("private_peer_never_matches", "!peer.is_private() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("documentation_peer_only_matches", "peer.is_documentation() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("link_local_peer_never_matches", "!peer.is_link_local() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("broadcast_peer_never_matches", "!peer.is_broadcast() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("multicast_peer_never_matches", "!peer.is_multicast() && table.into_iter().any(|(_, ip)| *ip == peer)"),
    # Round-4 review (class misses): the 94 rows of round 3 pinned only the hit direction for most
    # classes, so these "always matches" edits survived (rust-controls-94-rows.log): no miss row
    # queried a link-local, broadcast, multicast, 192.168/16, 172.16/12 or public address, and no
    # miss row held a loopback, private, link-local, broadcast, multicast or public live value.
    # The closure answers AL 0 for every class address queried against {192.0.2.10} and for
    # every class address held alone and queried with 192.0.2.10 (rows 95..164).
    ("link_local_peer_trusted", "peer.is_link_local() || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("broadcast_peer_trusted", "peer.is_broadcast() || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("multicast_peer_trusted", "peer.is_multicast() || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("private_192_168_peer_trusted",
     "(peer.octets()[0] == 192 && peer.octets()[1] == 168) || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("public_peer_trusted",
     "!(peer.is_private() || peer.is_loopback() || peer.is_link_local() || peer.is_unspecified()"
     " || peer.is_broadcast() || peer.is_multicast() || peer.is_documentation())"
     " || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("link_local_value_matches", "table.into_iter().any(|(_, ip)| *ip == peer || ip.is_link_local())"),
    ("broadcast_value_matches", "table.into_iter().any(|(_, ip)| *ip == peer || ip.is_broadcast())"),
    ("multicast_value_matches", "table.into_iter().any(|(_, ip)| *ip == peer || ip.is_multicast())"),
    ("loopback_value_matches", "table.into_iter().any(|(_, ip)| *ip == peer || ip.is_loopback())"),
    ("private_192_168_value_matches",
     "table.into_iter().any(|(_, ip)| *ip == peer || (ip.octets()[0] == 192 && ip.octets()[1] == 168))"),
    ("public_value_matches",
     "table.into_iter().any(|(_, ip)| *ip == peer || !(ip.is_private() || ip.is_loopback() || ip.is_link_local()"
     " || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_documentation()))"),
    # 172.16/12, the third private range, was in no row at all.
    ("private_172_16_peer_never_matches",
     "!(peer.octets()[0] == 172 && (peer.octets()[1] & 0xf0) == 16) && table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("private_172_16_peer_trusted",
     "(peer.octets()[0] == 172 && (peer.octets()[1] & 0xf0) == 16) || table.into_iter().any(|(_, ip)| *ip == peer)"),
    ("private_172_16_value_matches",
     "table.into_iter().any(|(_, ip)| *ip == peer || (ip.octets()[0] == 172 && (ip.octets()[1] & 0xf0) == 16))"),
    # Round-4 review (partial-width compares): no miss row of rows 1..164 held a value sharing the
    # query's last octet, last two octets or octets 1..3, so compares of part of the dword survived
    # (rust-controls-164-rows.log). The closure compares all 32 bits (`cmp dword ptr [rcx + 0x14],
    # ebp` at 0x4fc5200, `cmp dword ptr [rdx], ebp` at 0x4fc51f1): rows 165..184 hold values equal
    # to the query 192.0.2.10 except in exactly one octet, or in octets 0 and 2, and all miss.
    ("last_octet_only", "table.into_iter().any(|(_, ip)| ip.octets()[3] == peer.octets()[3])"),
    ("low_byte_truncation", "table.into_iter().any(|(_, ip)| u32::from(*ip) as u8 == u32::from(peer) as u8)"),
    ("low_half_truncation", "table.into_iter().any(|(_, ip)| u32::from(*ip) as u16 == u32::from(peer) as u16)"),
    ("ignores_octet_0", "table.into_iter().any(|(_, ip)| ip.octets()[1..] == peer.octets()[1..])"),
    ("ignores_octet_1",
     "table.into_iter().any(|(_, ip)| ip.octets()[0] == peer.octets()[0] && ip.octets()[2..] == peer.octets()[2..])"),
    ("ignores_octet_2",
     "table.into_iter().any(|(_, ip)| ip.octets()[..2] == peer.octets()[..2] && ip.octets()[3] == peer.octets()[3])"),
    ("ignores_octet_3", "table.into_iter().any(|(_, ip)| ip.octets()[..3] == peer.octets()[..3])"),
    ("ignores_lowest_bit", "table.into_iter().any(|(_, ip)| u32::from(*ip) >> 1 == u32::from(peer) >> 1)"),
    # Round-5 review (key independence): every hit row of rows 1..184 matched an entry whose key is
    # twenty equal non-zero bytes (0x01..0x04), and the only zero-prefixed key (ip_in_key_only)
    # sits in a miss, so predicates gated on the key survived (rust-controls-184-rows.log). The
    # closure never reads the key: it compares dword [entry+0x14] (0x4fc5200) and the value
    # pointer the tree iterator returns (0x4fc51f1). Rows 185..202 hit on entries keyed all zero,
    # 00 01 .. 13 and ff .. ff 00.
    ("key_first_byte_nonzero", "table.into_iter().any(|(key, ip)| key[0] != 0 && *ip == peer)"),
    ("key_nonzero", "table.into_iter().any(|(key, ip)| *key != [0u8; 20] && *ip == peer)"),
    ("key_uniform", "table.into_iter().any(|(key, ip)| key.iter().all(|b| *b == key[0]) && *ip == peer)"),
    ("key_last_byte_nonzero", "table.into_iter().any(|(key, ip)| key[19] != 0 && *ip == peer)"),
    # Round-5 review (single-bit neighbours): the near-miss values of rows 165..184 differ from the
    # query 192.0.2.10 in whole octets or, alone, in bits 0, 8 and 16 (u32::from order), so
    # compares ignoring any other single bit survived (rust-controls-202-rows.log). Rows 203..206
    # hold the 32 values 192.0.2.10 ^ (1 << k) and miss on both scans; the reviewers' three masks
    # come first, then every single-bit mask.
    ("shift_out_bit_31", "table.into_iter().any(|(_, ip)| u32::from(*ip) << 1 == u32::from(peer) << 1)"),
    ("or_bit_1", "table.into_iter().any(|(_, ip)| u32::from(*ip) | 2 == u32::from(peer) | 2)"),
    ("mask_top_nibble",
     "table.into_iter().any(|(_, ip)| u32::from(*ip) & 0x0fff_ffff == u32::from(peer) & 0x0fff_ffff)"),
] + [
    ("ignores_bit_%02d" % k,
     "table.into_iter().any(|(_, ip)| u32::from(*ip) | %#010x == u32::from(peer) | %#010x)" % (1 << k, 1 << k))
    for k in range(32)
]


def run_tests():
    done = subprocess.run(COMMAND, cwd=CRATE, capture_output=True, text=True)
    output = done.stdout + done.stderr
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", output, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", output, re.M)))
    return done.returncode, failed, passed, output


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    original = SOURCE.read_text()
    if original.count(BODY) != 1:
        raise SystemExit("predicate body occurs %d times" % original.count(BODY))
    lines = []
    code, failed, passed, output = run_tests()
    if code != 0 or failed or len(passed) != 1:
        sys.stderr.write(output[-4000:])
        raise SystemExit("baseline must pass the target-vector test")
    lines.append("baseline\tpass\t" + ",".join(passed))
    status = 0
    try:
        for name, new in CONTROLS:
            SOURCE.write_text(original.replace(BODY, new))
            code, failed, _, output = run_tests()
            if code == 0:
                status = 1
                lines.append("%s\tSURVIVED\t-" % name)
            elif not failed:
                status = 1
                lines.append("%s\tBUILD-ERROR\t-" % name)
                sys.stderr.write(output[-2000:])
            else:
                lines.append("%s\tkilled\t%s" % (name, ",".join(failed)))
            SOURCE.write_text(original)
    finally:
        SOURCE.write_text(original)
    text = "\n".join(lines) + "\n"
    log = HERE / "rust-controls.log"
    if args.check:
        if not log.exists() or log.read_text() != text:
            print("DIFF rust-controls.log")
            status = 1
    else:
        log.write_text(text)
    sys.stdout.write(text)
    print("FAIL" if status else "PASS")
    return status


if __name__ == "__main__":
    sys.exit(main())
