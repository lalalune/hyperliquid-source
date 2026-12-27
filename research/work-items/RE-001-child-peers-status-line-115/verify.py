"""Resolve the wire key and framing instructions from the authenticated executable."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from freeze_snapshot_115 import fixed, read_va, rip_target

EXPECTED_README_MD_EXACT = ['# Emit the child_peers status line from an ordered snapshot', '', 'RE-001, node runtime. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.', '', 'The Rust runtime exposes peer discovery and connection state. The [report-cache caller](../RE-001-node115-gossip-peer-status-report/README.md) also emits a named JSON record when a snapshot qualifies. The new offline encoder consumes the formatted first field and an ordered slice of observed rows. Each entry is a key/value pair, so sorting by address or serializing a JSON map would change the emitted bytes.', '', '* The [outer writer](../RE-001-gossip-report-frame-encoding-115/README.md) quotes the formatted first value, emits a second array containing the label and snapshot, closes both arrays and appends LF. The source leaves timestamp construction and scheduling at the caller.', '* The [sequence writer](../RE-001-gossip-report-peer-sequence-115/README.md) emits the key before the value, using iterator order. In the [key writer](../RE-001-gossip-report-key-object-115/README.md), the LEA at 0x5a2ff82 and length 2 at 0x5a2ff89 resolve to the literal **Ip**. The call at 0x5a2ffd0 supplies the [quoted dotted four-byte address](../RE-001-gossip-report-dotted-address-115/README.md).', '* The [value object](../RE-001-gossip-report-peer-value-fields-115/README.md) writes verified first and connection_count second. [Bit zero](../RE-001-gossip-report-verified-encoding-115/README.md) selects true or false. The [count writer](../RE-001-gossip-report-connection-count-encoding-115/README.md) passes the qword to the unsigned decimal formatter and appends the result without quotes.', '', 'The test compares the complete byte string for an empty snapshot and for a deliberately unsorted pair, with counts zero and u64::MAX and flag bytes 2 and 3. It uses local test data and does not connect to peers. The encoder begins with supplied rows and a preformatted time. Peer authentication, cache admission, clock reconstruction, ordering a raw peer table and delivery remain outside this boundary.', '', '```sh', 'python3 -B research/work-items/RE-001-child-peers-status-line-115/verify.py', 'cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test child_peers_report', '```', '', '## Review follow-up', '', 'The native writer traverses keyed peer state. The slice accepted by this', 'encoder now enforces one row per IPv4 key and returns the first repeated', 'address before producing any JSON. For unique keys, the input traversal order', 'and exact bytes still match the existing test fixtures. The old head emitted', 'two entries for `192.0.2.10` with different flag and count fields. The focused', 'suite went from 2 passes and 1 failure to 3 passes on Rust 1.95.0, macOS arm64.', 'The static verifier still matched the IP key, dotted-address call and all', 'seven framing stores.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
    raise AssertionError('README.md exact mismatch')


data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
key = rip_target(data, 0x5a2ff82, bytes.fromhex('488d35'), 7)
fixed(data, 0x5a2ff89, 'ba02000000')
assert read_va(data, key, 2) == b'Ip'
assert rip_target(data, 0x5a2ffd0, b'\xe8', 5) == 0x50a2ad0
for address, instruction in ((0x50e7cd3, 'c6005b'), (0x50e7d22, 'c604302c'),
                             (0x50e7d47, 'c604305b'), (0x50e7db7, 'c604302c'),
                             (0x50e7f11, 'c604305d'), (0x50e7f3c, 'c604315d'),
                             (0x50e7f8a, '41c604040a')):
    fixed(data, address, instruction)
print(f"wire key {read_va(data, key, 2)!r} at {key:#x}; dotted-address call and 7 frame stores matched")
