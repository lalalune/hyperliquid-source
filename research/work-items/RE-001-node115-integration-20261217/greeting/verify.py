"""Check the exact #115 TCP negative from the two compiler and target byte strings."""
import hashlib
import json
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("verification requires asserts")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare

EXPECTED_README_MD_EXACT = ['# RE-012 · Issue #3911 · TCP greeting decoder at 0x2ce1590', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '', '## Evidence', '', 'Change types: non-ui', '', 'Proof of change: The [greeting decoder](../../RE-012-node115-transport-greeting-decode/README.md)', 'in `c569c9eb8` has the right length and six confirmed relocation', 'fields. It still differs at 34 other byte positions. The first difference', 'at +102 concerns the register holding the result tag of the first scalar', 'read. The Rust compiler uses DL and #115 uses CL. The return at +368', 'writes the tag and the next byte first in the rebuilt object and last', 'in #115. The target writes the word at +2 first. Both variants converge', 'at +394. These register and store differences stay unmasked.', '', '[Static comparison](observations.log) checks both complete body hashes,', 'the six destinations, all 34 mismatches, and 414 single-bit controls.', '[Offline logs](offline.log) retain the Linux replay, the two original', 'census failures and the focused regression run. The old tests required', 'every same-length window to pass. That contradicted the original decoder', 'test and blocked validation of the four independent map bodies in', '#11164. The census now requires the exact failed compiler body, target', 'digest and difference positions while this row is unequal. Every other', 'row must qualify. The catalogue must count the unequal row only as a', 'comparison. No masks, byte counts, original results or gates changed.', '', '## Reproduce', '', "Run the original packet's locked Linux build for the object replay.", 'From the root of the integrated revision run the following commands.', '', '```sh', 'p=research/work-items/RE-001-node115-integration-20261217/greeting', 'python3 -B "$p/verify.py" | diff - "$p/observations.log"', 'python3 -B -m pytest -q --tb=short tests/test_transport_greeting_decode_115.py \\', '  tests/test_transport_peer_placement_115.py tests/test_transport_visitor_placement_115.py \\', '  tests/test_first_party_byte_census_115.py tests/test_node115_catalogue.py \\', '  tests/test_audit_i8595_source_license_bom_115.py', '```', '', 'The full decoder, the 243-byte scalar helper and transport identity remain open.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
    raise AssertionError('README.md exact mismatch')


p = HERE.parents[1] / "RE-012-node115-transport-greeting-decode"
r = json.loads((p / "records.json").read_bytes())
s = bytes.fromhex((p / "rebuilt.hex").read_text())
image = load_image()
start, end = image.exact_fde(0x2ce1590)
off = image.offset(start)
t = bytes(image.blob[off:off + end - start])
assert SHA256 == r["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert (start, end) == (r["start"], r["end"]) == (0x2ce1590, 0x2ce172e)
assert len(s) == len(t) == 414
print("node115", SHA256, hex(start), hex(end))
for name, body in (("source", s), ("target", t)):
    digest = hashlib.sha256(body).hexdigest()
    assert digest == r[name + "_body_sha256"]
    print(name, digest)
rels = r["object"]["relocations"]
assert [(v["offset"], v["kind"], v["addend"]) for v in rels] == [
    (offset, 4 if offset < 240 else 2, -4) for offset in (96, 211, 243, 252, 352, 364)
]
covered = {v["offset"] + j for v in rels for j in range(4)}
for v in rels:
    i = v["offset"]
    dest = start + i + 4 + int.from_bytes(t[i:i+4], "little", signed=True)
    assert dest == v["destination"]
    print("field", i, hex(dest))
raw = {i for i in range(len(t)) if t[i] != s[i]}
other = raw - covered
assert len(raw) == 58 and len(covered) == 24 and len(other) == 34
actual = compare(s, t, rels)
assert actual == r["comparison"] and not actual["relocation_qualified"]
assert sorted(other) == actual["non_relocation_difference_offsets"]
print("unmasked", *sorted(other))
for i in range(len(t)):
    changed = bytearray(s)
    changed[i] ^= 1
    cmp = compare(changed, t, rels)
    assert not cmp["raw_equal"] and not cmp["relocation_qualified"]
    assert cmp["non_relocation_difference_offsets"] == sorted(
        ((other - {i}) | ({i} if changed[i] != t[i] else set())) - covered
    )
print("414 single-bit source changes, no false full match")
