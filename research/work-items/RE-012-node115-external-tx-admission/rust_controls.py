#!/usr/bin/env python3
"""RE-012 #3911: Rust corruption controls for net_utils::tcp::admission.

Each control rewrites one expression of src/net-utils/src/tcp/admission.rs, runs the
target-vector tests (tcp::admission::target_vectors, which read vectors.tsv and teardown.tsv
of this packet) and must make them fail. The unmodified source must pass first. The file is
restored after every control, also on error. Writes rust-controls.log; --check compares the
fresh result with the retained log instead.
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
COMMAND = ["cargo", "test", "--offline", "--features", "async-tcp", "--lib", "tcp::admission::target_vectors"]

EXEMPT = "key.ip != IpAddr::V4(EXEMPT_PEER)"
RELEASE = """        if let Some(count) = self.0.lock().get_mut(&key) {
            *count = count.saturating_sub(1);
        }"""
EXTERNAL = """) -> Admission {
    if counts.try_acquire(PeerKey {
        ip: peer.ip(),
        listener_port,
    }) {"""

CONTROLS = [
    ("cap_3", "pub const MAX_CONNECTIONS_PER_PEER: u64 = 2;", "pub const MAX_CONNECTIONS_PER_PEER: u64 = 3;"),
    ("exempt_any_loopback", EXEMPT, "!key.ip.is_loopback()"),
    ("exempt_ignores_family", EXEMPT,
     "!matches!(key.ip, IpAddr::V4(v4) if v4 == EXEMPT_PEER)"
     " && !matches!(key.ip, IpAddr::V6(v6) if v6.octets()[..4] == EXEMPT_PEER.octets())"),
    ("wrapping_increment", "*count = count.saturating_add(1);", "*count = count.wrapping_add(1);"),
    ("wrapping_release", "*count = count.saturating_sub(1);", "*count = count.wrapping_sub(1);"),
    ("release_inserts_missing_key", RELEASE,
     "        let mut map = self.0.lock();\n        let count = map.entry(key).or_insert(0);\n"
     "        *count = count.saturating_sub(1);"),
    ("external_closes_ipv6", EXTERNAL,
     ") -> Admission {\n    if peer.is_ipv6() {\n        return Admission::ClosedIpv6;\n    }\n"
     "    if counts.try_acquire(PeerKey {\n        ip: peer.ip(),\n        listener_port,\n    }) {"),
    ("external_keys_peer_port", EXTERNAL, EXTERNAL.replace("listener_port,\n    })", "listener_port: peer.port(),\n    })")),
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
    lines = []
    code, failed, passed, output = run_tests()
    if code != 0 or failed or len(passed) != 3:
        sys.stderr.write(output[-4000:])
        raise SystemExit("baseline must pass all three target-vector tests")
    lines.append("baseline\tpass\t" + ",".join(passed))
    status = 0
    try:
        for name, old, new in CONTROLS:
            if original.count(old) != 1:
                raise SystemExit("control %s: pattern occurs %d times" % (name, original.count(old)))
            SOURCE.write_text(original.replace(old, new))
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
