import json, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/byte_window_overlaps.py"
REG = "research/byte-windows.json"
DATA_REG = "research/data-windows.json"


def code(wid, start, end, **extra):
    return {"id": wid, "target": "node115", "start": start, "end": end, **extra}


def data(wid, address, size, **extra):
    return {"id": wid, "target": "node115", "address": address,
            "size": size, **extra}


class ByteWindowOverlapsValidation(unittest.TestCase):
    def run_tool(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for path, content in files.items():
                target = root / path
                self.assertTrue(target.resolve().is_relative_to(root), path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content if isinstance(content, str)
                                  else json.dumps(content))
            return subprocess.run([sys.executable, str(TOOL)], cwd=tmp,
                                  capture_output=True, text=True)

    def clean(self, files):
        result = self.run_tool(files)
        self.assertEqual((result.returncode, result.stdout), (0, ""),
                         result.stderr)

    def refused(self, files, reason=None):
        result = self.run_tool(files)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("byte_window_overlaps:", result.stderr)
        if reason is not None:
            self.assertIn(reason, result.stderr)

    def test_data_registry_shards_are_checked(self):
        # The companion lists its own shards; reading only the companion
        # file left every window in them outside the overlap check, so a
        # data window overlapping a code window reported clean.
        files = {
            REG: {"schema_version": 1, "windows": [code("code", 0, 16)]},
            DATA_REG: {"schema_version": 1, "data_windows": [],
                       "shards": ["research/data-windows/a.json"]},
            "research/data-windows/a.json": {
                "schema_version": 1, "windows": [],
                "data_windows": [data("data", 8, 16)]},
        }
        result = self.run_tool(files)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(
            result.stdout,
            f"code@{REG} [0x0,0x10) overlaps "
            "data@research/data-windows/a.json [0x8,0x18)\n")
        # Disjoint and merely adjacent extents across both registries and
        # their shards stay clean, as does a schema-less legacy index and
        # a missing companion.
        files["research/data-windows/a.json"]["data_windows"] = [
            data("data", 16, 16)]
        self.clean(files)
        self.clean({REG: {"windows": [code("a", 0, 8), code("b", 8, 16)]}})
        # A validated row for another target never overlaps node115.
        self.clean({REG: {"windows": [
            code("a", 0, 16),
            {"id": "other", "target": "node116", "start": 0, "end": 16}]}})

    def test_duplicate_keys_and_malformed_json_are_refused(self):
        # Plain json.loads kept only the last "windows" list, discarding
        # the shadowed rows before the sweep; malformed JSON crashed with
        # a traceback instead of the documented exit 2.
        self.refused({REG: '{"windows": [{"id": "a", "target": "node115",'
                           ' "start": 0, "end": 8}], "windows": []}'})
        self.refused({REG: "{oops"})
        self.refused({REG: ""})
        self.refused({REG: {"windows": []}, DATA_REG: "{oops"})
        self.refused({REG: {"windows": [], "shards": ["s.json"]},
                      "s.json": '{"windows": [], "windows": []}'})

    def test_registry_shape_matches_the_reader_contract(self):
        self.refused({REG: [{"id": "a"}]})
        self.refused({REG: {"windows": {"a": code("a", 0, 8)}}})
        self.refused({REG: {"data_windows": {"d": data("d", 0, 8)}}})
        self.refused({REG: {"windows": [], "shards": "s.json"}})
        self.refused({REG: {"windows": [], "shards": [7]}})
        self.refused({REG: {"schema_version": 2, "windows": []}})
        self.refused({REG: {"schema_version": True, "windows": []}})
        # A shard without a windows list, a nested shard list, and a
        # listed shard that cannot be read were silently skipped.
        self.refused({REG: {"windows": [], "shards": ["s.json"]},
                      "s.json": {"data_windows": []}})
        self.refused({REG: {"windows": [], "shards": ["s.json"]},
                      "s.json": {"windows": [], "shards": ["t.json"]},
                      "t.json": {"windows": [code("a", 0, 8)]}})
        self.refused({REG: {"windows": [], "shards": ["missing.json"]}},
                     "missing.json listed but not readable")
        self.refused({REG: {"windows": []}, DATA_REG: ["not", "an", "object"]})

    def test_shard_paths_are_contained_and_listed_once(self):
        for shard in ("../outside.json", "/abs.json", "a/../../x.json", "",
                      REG, DATA_REG, "a\\b.json", "C:/x.json"):
            # Invalid names are registry inputs. Materializing them as
            # fixture files can write outside the temporary directory.
            with self.subTest(shard=shard):
                self.refused({REG: {"windows": [], "shards": [shard]}},
                             f"shard path escapes the repository: {shard!r}")
        # A repeated shard was silently deduplicated; the same shard
        # listed by both indexes would double-count its windows.
        self.refused({REG: {"windows": [], "shards": ["s.json", "s.json"]},
                      "s.json": {"windows": [code("a", 0, 8)]}})
        self.refused({REG: {"windows": [], "shards": ["S.json", "s.json"]},
                      "S.json": {"windows": []}, "s.json": {"windows": []}})
        self.refused({REG: {"windows": [], "shards": ["s.json"]},
                      DATA_REG: {"data_windows": [], "shards": ["s.json"]},
                      "s.json": {"windows": [code("a", 0, 8)]}})
        # Alias spellings read the same file as the canonical path,
        # so they listed a shard (or an index) a second time past
        # the listed-once check; an empty-window shard read twice
        # still reported clean.
        for shard in ("./s.json", "a//s.json", "a/./s.json", "s.json/",
                      ".", "./" + REG, "research//data-windows.json"):
            with self.subTest(shard=shard):
                self.refused({REG: {"windows": [], "shards": [shard]},
                              "s.json": {"windows": []}},
                             f"shard path escapes the repository: {shard!r}")
        self.refused({REG: {"windows": [],
                            "shards": ["s.json", "./s.json"]},
                      "s.json": {"windows": []}})

    def test_symlinked_shard_outside_worktree_is_refused(self):
        # The shard path is contained lexically, but the file is a
        # symlink to a clean registry outside the worktree: reading
        # it reported no overlaps for windows the repository does
        # not hold, instead of the documented exit 2.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            outside = root / "outside.json"
            outside.write_text(json.dumps({"windows": []}))
            work = root / "work"
            (work / "research").mkdir(parents=True)
            (work / REG).write_text(json.dumps(
                {"windows": [code("a", 0, 8)], "shards": ["s.json"]}))
            (work / "s.json").symlink_to(outside)
            result = subprocess.run([sys.executable, str(TOOL)], cwd=work,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2,
                             result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("s.json exists but is not readable",
                          result.stderr)

    def test_window_rows_need_ids_targets_and_unique_ids(self):
        for row in ({"target": "node115", "start": 0, "end": 8},
                    code("", 0, 8), code(7, 0, 8), code(["a"], 0, 8),
                    {"id": "a", "start": 0, "end": 8},
                    {"id": "a", "target": 7, "start": 0, "end": 8},
                    "a", None):
            self.refused({REG: {"windows": [row]}})
        # A repeated id hid one window behind the other wherever the two
        # rows lived, even when their extents were disjoint.
        self.refused({REG: {"windows": [code("a", 0, 8), code("a", 16, 24)]}})
        self.refused({REG: {"windows": [code("a", 0, 8)],
                            "shards": ["s.json"]},
                      "s.json": {"windows": [code("a", 16, 24)]}})
        self.refused({REG: {"windows": [code("a", 0, 8)]},
                      DATA_REG: {"data_windows": [data("a", 16, 8)],
                                 "shards": ["d.json"]},
                      "d.json": {"windows": [],
                                 "data_windows": [data("b", 32, 8)]}})

    def test_extents_are_validated(self):
        for row in (code("a", -8, 8), code("a", 8, 8), code("a", 16, 8),
                    code("a", True, 8), code("a", 0.0, 8),
                    code("a", "0", 8), {"id": "a", "target": "node115"},
                    {"id": "a", "target": "other", "start": 8, "end": 8}):
            self.refused({REG: {"windows": [row]}})
        for row in (data("d", True, 8), data("d", -8, 8), data("d", 0, 0),
                    data("d", 0, -8), data("d", "0", 8),
                    {"id": "d", "target": "node115", "size": 8},
                    {"id": "d", "target": "node115", "address": 0},
                    data("d", 0, 8, start=0), data("d", 0, 8, end=8)):
            self.refused({REG: {"windows": []},
                          DATA_REG: {"data_windows": [row]}})


if __name__ == "__main__":
    unittest.main()
