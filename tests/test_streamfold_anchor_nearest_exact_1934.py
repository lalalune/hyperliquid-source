import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-streamfold-placement-115"
spec = importlib.util.spec_from_file_location("streamfold_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch

BODY = b"x" * 16
SHA = hashlib.sha256(BODY).hexdigest()


class Image:
    def __init__(self, starts):
        self.fdes = {s: {"end": s + 16} for s in starts}

    def body(self, start, length):
        return BODY[:length]


class AnchorExact(unittest.TestCase):
    def test_tied_nearest_helper_refused(self):
        starts = [v.START - 16, v.START + 16]
        rows = [{"target": "node115", "label": "record an action (x",
                 "start": s, "end": s + 16, "target_body_sha256": SHA,
                 "source": {"body_sha256": SHA}} for s in starts]
        with tempfile.TemporaryDirectory() as d:
            shard = Path(d) / "research/byte-windows"
            shard.mkdir(parents=True)
            (shard / "assets-p02.json").write_text(json.dumps({"windows": rows}))
            with patch.object(v, "ROOT", Path(d)):
                with self.assertRaisesRegex(ValueError, "ambiguous registered helper"):
                    v.anchor(Image(starts), "record")


if __name__ == "__main__":
    unittest.main()
