"""Regression: records missing one matched window must not verify."""
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-placed-insert-5187640"
spec = importlib.util.spec_from_file_location("placed_insert_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

VA = 0x5187640
BODY = b"A" * 16


class Target:
    fde = {VA: VA + 16}
    got_imports = {}

    def body(self, va):
        return BODY

    def at(self, va, size):
        return ".gcc_except_table", b"L" * size

    def operand(self, at):
        return 0


class WindowExact(unittest.TestCase):
    def test_dropped_window_refused(self):
        sha = hashlib.sha256(BODY).hexdigest()
        record = dict(start=VA, end=VA + 16, source_offset=0, source_body_sha256=sha,
                      target_body_sha256=sha, relocations=[],
                      non_relocation_difference_offsets=[], raw_equal_bytes=16,
                      non_relocation_bytes=16, lsda_va=0x1000, lsda_bytes=4,
                      lsda_sha256=hashlib.sha256(b"L" * 4).hexdigest())
        doc = {"target_sha256": v.TARGET_SHA, "bodies_sha256": sha, "records": [record]}
        fake = lambda body, target, rels: dict(  # noqa: E731
            relocation_qualified=True, non_relocation_difference_offsets=[],
            raw_equal_bytes=16, non_relocation_bytes=16)
        with patch.object(v, "compare", fake):
            with self.assertRaisesRegex(RuntimeError, "window set"):
                v.verify(Target(), doc, BODY)


if __name__ == "__main__":
    unittest.main()
