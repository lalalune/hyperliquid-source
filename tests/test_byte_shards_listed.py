"""Every shard file under research/byte-windows/ is listed in the registry index.

byte_progress.load_registry reads only the shards that research/byte-windows.json lists under
"shards". A shard committed without its list entry (seen 17 times by 2026-12-24, evidence pinned,
list entry missing) silently drops its windows from every count. Shards whose windows were
superseded by later registrations stay unlisted and are named in SUPERSEDED.
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Unlisted on purpose: their windows overlap windows registered later (checked 2026-12-24).
SUPERSEDED = {
    "assets-token-info-decoders.json",
    "dep-rust-alloc-book-trigger-collect.json",
    "deps-pc-serialize.json",
    "fp-storage-3910-dec24-row-count-u64.json",  # 0x51eb190, counted in fp-storage.json since 9b47f3206e
    "order-admission-b99.json",
    "re-001-i3912-outcome-deploy-clone-units.json",
    "rust-core-p05-reply-niche-drops.json",
    "vendored-crates-i3912-fixedbytes-strread.json",
}

# Unlisted and not yet listable: evidence digests not pinned in the index, and 0x4fc92c0 overlaps
# node115-node-runtime-profiled-locks-wave34-4fc92c0 (its four info-api windows overlap nothing). For its author.
PENDING = {"re-012-node115-state-value-reads.json"}


class ShardsListed(unittest.TestCase):
    def test_every_shard_file_is_listed(self):
        listed = set(json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))["shards"])
        files = {"research/byte-windows/" + p.name for p in (ROOT / "research/byte-windows").glob("*.json")}
        unlisted = sorted(f for f in files - listed if f.rsplit("/", 1)[1] not in SUPERSEDED | PENDING)
        self.assertEqual(unlisted, [], "shard files missing from research/byte-windows.json shards")


if __name__ == "__main__":
    unittest.main()
