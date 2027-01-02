"""RE-010 #3914: node #115 nonce admission check 0x4228080 rebuilds to the target bytes outside two call fields."""
import fcntl
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-nonce-check-identity"
RESULT = [["check", 649, 641, False], ["search", 272, 272, True], ["fold", 812, 796, False]]
# Cargo hashes the absolute path of the probe's chrono path dependency into -C metadata, and the symbol hashes
# decide the order of the probe's two VecDeque::binary_search_by monomorphs. With cargo +1.95.0 the fixed roots
# LAYOUTS/a and LAYOUTS/b link both orders: the check's call to the 272-byte search reads -1656 from a, -1368 from b.
LAYOUTS = Path("/tmp/hl-node115-i3914-nonce-layout")


def replay(root):
    out = subprocess.run([sys.executable, "-B", str(root / PACKET.relative_to(ROOT) / "verify.py")], cwd=root,
                         check=True, capture_output=True, text=True).stdout.strip().splitlines()
    return json.loads(out[-2])["link_layout"], json.loads(out[-1])


class NonceCheckIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        self.assertEqual(replay(ROOT)[1], RESULT)

    def test_packet_replays_from_both_link_layouts(self):
        (ROOT / "work").mkdir(exist_ok=True)
        calls = []
        with open(str(LAYOUTS) + ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            shutil.rmtree(LAYOUTS, ignore_errors=True)
            try:
                for name in ("a", "b"):
                    root = LAYOUTS / name
                    shutil.copytree(PACKET, root / PACKET.relative_to(ROOT))
                    for link in ("tools", "artifacts", "src", "work"):
                        (root / link).symlink_to(ROOT / link)
                    layout, result = replay(root)
                    self.assertEqual(result, RESULT)
                    calls.append(layout["check"][0])
            finally:
                shutil.rmtree(LAYOUTS, ignore_errors=True)
        self.assertEqual(calls, [-1656, -1368])

    def test_wrapper_packet_replays(self):
        wrapper = ROOT / "research/work-items/RE-010-node115-nonce-admit-wrapper-identity"
        out = subprocess.run([sys.executable, "-B", str(wrapper / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [616, 576, 576])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        rows = dict((w["id"], w) for w in reg["windows"] if w["id"].startswith("node115-i3914-l1-shared-nonce-"))
        self.assertEqual(sorted((w["start"], w["end"], w.get("dependency")) for w in rows.values()),
                         [(0x4228080, 0x4228309, None), (0x4228310, 0x4228578, None), (0x450c430, 0x450c75c, "rust-alloc"),
                          (0x4551530, 0x4551640, "rust-alloc")])
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual([[r["target_va"] for r in w["relocations"]] for w in records["windows"]],
                         [["0x4551530", "0x450c430"], [], ["0x35bd8a0", "0x4555f40", "0x35bd8a0", "0x4555f40"]])
        # The stripped symbol names of the two binary_search_by callees are equal; the probe callee sizes are not.
        self.assertEqual([[r["callee_size"] for r in w["relocations"]] for w in records["windows"]],
                         [[272, 812], [], [146, 284, 146, 284]])


if __name__ == "__main__":
    unittest.main()
