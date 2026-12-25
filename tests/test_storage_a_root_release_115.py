"""RE-009 #3910. Replay lower storage hash tree drops and writer bindings."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-009-i3910-a-root-release"
spec = importlib.util.spec_from_file_location("root_release", P / "verify_root.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

history_spec = importlib.util.spec_from_file_location(
    "storage_vector_history", ROOT / "research/work-items/RE-009-i3910-vector-link/historical.py")
history = importlib.util.module_from_spec(history_spec)
history_spec.loader.exec_module(history)


class RootRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = m.v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
        cls.report = json.loads((P / "records.json").read_text())
        cls.excerpts = bytes.fromhex((P / "rebuilt.hex").read_text())

    def test_both_extents_and_all_displacements(self):
        rows = self.report["records"]
        self.assertEqual(m.shard(rows), history.original(m.SHARD))
        self.assertEqual([r["start"] for r in rows], [m.NODE, m.CHILD])
        for r in rows:
            start = r["start"]
            size = r["end"] - start
            source = self.excerpts[r["source_offset"]:][:size]
            body = bytearray(self.target.read(".text", start, size))
            self.assertEqual(m.v.sha(body), r["target_body_sha256"])
            self.assertEqual(m.verify_row(self.target, r, source, body), r["comparison"])
            self.assertEqual(len(r["relocations"]), 9)
            for i in range(size):
                body[i] ^= 1
                with self.assertRaises((ValueError, KeyError)):
                    m.verify_row(self.target, r, source, body)
                body[i] ^= 1

    def test_writer_references_including_diagnostics(self):
        writer = self.report["writer"]
        self.assertFalse(writer["credited"])
        source = bytes.fromhex(writer["source_hex"])
        self.assertEqual(m.v.sha(source), writer["source_sha256"])
        data = self.target.read(".text", m.WRITER, 348)
        self.assertEqual(m.v.sha(data), writer["target_sha256"])
        for r, (offset, addr, dest, name) in zip(writer["links"], m.WRITER_FIELDS, strict=True):
            self.assertEqual(r["role"], name)
            self.assertEqual(m.v.rel32(source, writer["source_va"], r["source_offset"]),
                             r["source_address"])
            self.assertEqual(m.v.rel32(data, m.WRITER, offset), addr)
            if dest is None:
                self.assertEqual(m.literal(self.target, addr), r["source_value"])
            else:
                self.assertEqual(m.destination(self.target, addr, name), dest)
        self.assertEqual(writer["links"][3]["source_value"],
                         ["failed to write the buffered data", 23, 0])

    def test_reject_wrong_helper_even_on_unwind_path(self):
        row = self.report["records"][0]
        body = self.target.read(".text", m.NODE, 300)
        relocs = [dict(r) for r in row["relocations"]]
        last_child = [r for r in relocs if r["name"] == "child"][-1]
        last_child["name"] = "writer"
        with self.assertRaisesRegex(ValueError, "destination"):
            m.verify_row(self.target, dict(row, relocations=relocs), self.excerpts[:300], body)

    def test_update_layout_anchors(self):
        for addr, raw in (
            (0x160B3BC, "0fb64f69"), (0x160B3C3, "0fb64768"),
            (0x160B40E, "410a466a"), (0x160B466, "498b4e60"), (0x160B46A, "410fb6766b"),
            (0x160B557, "418b8690000000"), (0x160B55E, "4883f837"),
            (0x160B574, "410f11840e94000000"),
        ):
            expected = bytes.fromhex(raw)
            self.assertEqual(self.target.read(".text", addr, len(expected)), expected)
