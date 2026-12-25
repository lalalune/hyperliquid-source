"""RE-007 #3920: .eh_frame data windows of dex-registry functions from rebuilt unwind records."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-dex-registry-unwind-data-windows"
SPEC = importlib.util.spec_from_file_location("dex_registry_unwind_data_windows", PACKET / "register.py")
wrapper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapper)
R = wrapper.R
SHARD = "research/data-windows/dex-registry-unwind-eh-frame.json"


class DexRegistryUnwindDataWindows(unittest.TestCase):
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
        skipped = json.loads((PACKET / "summary.json").read_text())["left_out"]
        files, shards = R.outputs(self.layout, self.rows, R.Counter(skipped))
        for name, blob in files.items():
            self.assertEqual((PACKET / name).read_bytes(), blob, name)
        self.assertEqual(list(shards), [SHARD])
        self.assertEqual(json.loads((ROOT / SHARD).read_text()), shards[SHARD])
        doc = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD, doc["shards"])
        self.assertNotIn(R.SHARDS[".gcc_except_table"], doc["shards"])

    def test_counts(self):
        fdes = [r for r in self.rows if r[0] == ".eh_frame"]
        self.assertEqual(len(fdes), 84)
        self.assertEqual(sum(len(r[2]) for r in fdes), 6088)
        self.assertEqual(len(json.loads((ROOT / SHARD).read_text())["data_windows"]), 75)

    def test_every_record_is_a_dex_registry_window(self):
        for section, va, blob, start, owner, fields in self.rows:
            text = self.windows[start]
            self.assertEqual(text[1], "dex-registry", hex(start))
            self.assertEqual(text[0], self.layout.target.fdes[start]["end"], hex(start))

    def test_no_fde_in_another_data_window(self):
        mine = [(w["address"], w["address"] + w["size"]) for w in json.loads((ROOT / SHARD).read_text())["data_windows"]]
        for path in sorted((ROOT / "research/data-windows").glob("*.json")):
            if str(path.relative_to(ROOT)) == SHARD:
                continue
            for w in json.loads(path.read_text()).get("data_windows", []):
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
