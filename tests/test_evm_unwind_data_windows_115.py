"""RE-011 #3918: .eh_frame data windows of evm functions from rebuilt unwind records."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-evm-unwind-data-windows"
SPEC = importlib.util.spec_from_file_location("evm_unwind_data_windows", PACKET / "register.py")
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
wrapper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapper)
R = wrapper.R
SHARD = "research/data-windows/evm-unwind-eh-frame.json"


class EvmUnwindDataWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = R.Layout(R.unwind.load_target())
        cls.windows = R.text_windows()
        cls.rows, cls.stale = R.committed(cls.layout, cls.windows)

    def test_packet_home(self):
        self.assertEqual(R.HERE, PACKET)
        self.assertEqual(R.SHARDS[".eh_frame"], SHARD)
        self.assertEqual(R.REGISTERED, (".eh_frame",))

    def test_committed_files_reproduce(self):
        skipped = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))["left_out"]
        files, shards = R.outputs(self.layout, self.rows, R.Counter(skipped))
        for name, blob in files.items():
            self.assertEqual((PACKET / name).read_bytes(), blob, name)
        self.assertEqual(list(shards), [SHARD])
        self.assertEqual(json.loads((ROOT / SHARD).read_text(encoding='utf-8')), shards[SHARD])
        doc = json.loads((ROOT / "research/data-windows.json").read_text(encoding='utf-8'))
        self.assertIn(SHARD, doc["shards"])
        self.assertNotIn(R.SHARDS[".gcc_except_table"], doc["shards"])

    def test_counts(self):
        fdes = [r for r in self.rows if r[0] == ".eh_frame"]
        self.assertEqual(len(fdes), 353)
        self.assertEqual(sum(len(r[2]) for r in fdes), 24600)
        self.assertEqual(len(json.loads((ROOT / SHARD).read_text(encoding='utf-8'))["data_windows"]), 219)

    def test_every_record_is_an_evm_window(self):
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        for section, va, blob, start, owner, fields in self.rows:
            text = self.windows[start]
            if text[1] != "evm":
                # An identical copy of an evm function whose owner was corrected later.
                self.assertRegex(rows[start]["label"], r"^(?:exact copy of|same compiled body as) node115-evm-", hex(start))
            self.assertEqual(text[0], self.layout.target.fdes[start]["end"], hex(start))

    def test_no_fde_in_another_data_window(self):
        mine = [(w["address"], w["address"] + w["size"]) for w in json.loads((ROOT / SHARD).read_text(encoding='utf-8'))["data_windows"]]
        for path in sorted((ROOT / "research/data-windows").glob("*.json")):
            if str(path.relative_to(ROOT)) == SHARD:
                continue
            for w in json.loads(path.read_text(encoding='utf-8')).get("data_windows", []):
                if w.get("target") == "node115" and w.get("section") == ".eh_frame":
                    lo, hi = w["address"], w["address"] + w["size"]
                    for a, b in mine:
                        self.assertFalse(a < hi and lo < b, (hex(a), path.name))

    def test_filled_fields_depend_on_the_addresses(self):
        fde = next(r for r in self.rows if r[0] == ".eh_frame" and self.layout.target.fdes[r[3]]["lsda"])
        section, va, blob, start, owner, fields = fde
        node = self.layout.target.fdes[start]
        compiled = bytearray(blob)
        for field in fields:
            offset, _, _, value = field.split(":")
            R.put(compiled, int(offset), int(value))
        cie = int(fields[0].split(":")[2], 16)
        want = self.layout.bytes(".eh_frame", va, len(blob))
        self.assertEqual(R.fill_fde(compiled, va, start, cie, node["lsda"]), want)
        self.assertNotEqual(R.fill_fde(compiled, va, start + 1, cie, node["lsda"]), want)
        other = next(c for c in self.layout.cies if c != cie)
        self.assertNotEqual(R.fill_fde(compiled, va, start, other, node["lsda"]), want)
        self.assertNotEqual(R.fill_fde(compiled, va, start, cie, node["lsda"] + 4), want)
        self.assertNotEqual(bytes(compiled), want)


if __name__ == "__main__":
    unittest.main()
