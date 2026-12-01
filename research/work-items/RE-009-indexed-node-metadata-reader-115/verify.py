"""Verify the two inputs independently and check the numeric and text conversion sites."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from freeze_snapshot_115 import fixed, rip_target

binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
doc = (ROOT / 'artifacts/node/115/node_metadata.json').read_bytes()
assert hashlib.sha256(binary).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert hashlib.sha256(doc).hexdigest() == '9d4e9dd2f8a832ed7cff5eeba815ee5db7665d467cc49957d32b615acbcfa87e'
assert rip_target(binary, 0x4d5175a, b'\xe8', 5) == 0x4ef71b0
for va, raw in ((0x4d517fe, '4885c0740b4883f801750f4885d2786a'), (0x4ef71ba, '66813e3078'),
                (0x4ef7224, '4839ca7546'), (0x4e25a3c, '48c784249800000020000000')):
    fixed(binary, va, raw)
hvs = json.loads(doc)['hvs']
payload = hvs['c']['NodeMetadata']
bh = bytes.fromhex(payload['bh'].removeprefix('0x'))
assert (hvs['hyperliquid_index'], payload['hv'], len(bh)) == (115, 109, 32)
print(f"index=115 hv=109 bh={bh.hex()}; numeric, string and width sites match")
