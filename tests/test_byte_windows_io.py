"""replace_windows must not partially rewrite the registry on a missing id."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_windows_io import replace_windows


class ReplaceWindowsTests(unittest.TestCase):
    def _registry(self, root):
        (root / "research").mkdir()
        shard = root / "research" / "shard.json"
        shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n", encoding="utf-8")
        index = root / "research" / "byte-windows.json"
        index.write_text(
            json.dumps({"shards": ["research/shard.json"], "windows": [{"id": "b", "v": 2}]}) + "\n",
            encoding="utf-8",
        )
        return shard, index

    def test_missing_id_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaises(KeyError):
                replace_windows(root, {"a": {"id": "a", "v": 9}, "missing": {"id": "missing"}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)

    def test_id_duplicated_across_shards_replaces_everywhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "research").mkdir()
            shards = []
            for name in ("shard1.json", "shard2.json"):
                shard = root / "research" / name
                shard.write_text(
                    json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                    encoding="utf-8",
                )
                shards.append(shard)
            index = root / "research" / "byte-windows.json"
            index.write_text(
                json.dumps(
                    {
                        "shards": ["research/shard1.json", "research/shard2.json"],
                        "windows": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            replace_windows(root, {"a": {"id": "a", "v": 9}})
            for shard in shards:
                self.assertEqual(
                    json.loads(shard.read_text())["windows"], [{"id": "a", "v": 9}]
                )

    def test_replacement_with_mismatched_id_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaises(ValueError):
                replace_windows(root, {"a": {"id": "renamed", "v": 9}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)

    def test_unserializable_replacement_writes_nothing(self):
        # Serialization used to happen per file during the writes, so a
        # value JSON cannot spell in the second shard left the first
        # shard already rewritten.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "research").mkdir()
            shards = []
            for name, wid in (("shard1.json", "a"), ("shard2.json", "b")):
                shard = root / "research" / name
                shard.write_text(
                    json.dumps({"windows": [{"id": wid, "v": 1}]}) + "\n",
                    encoding="utf-8",
                )
                shards.append(shard)
            index = root / "research" / "byte-windows.json"
            index.write_text(
                json.dumps(
                    {
                        "shards": ["research/shard1.json", "research/shard2.json"],
                        "windows": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            before = tuple(p.read_bytes() for p in (*shards, index))
            with self.assertRaises(TypeError):
                replace_windows(
                    root,
                    {"a": {"id": "a", "v": 9}, "b": {"id": "b", "v": {1, 2}}},
                )
            self.assertEqual(tuple(p.read_bytes() for p in (*shards, index)), before)

    def test_non_finite_replacement_writes_nothing(self):
        # json.dumps spells NaN/Infinity as bare tokens that are not
        # valid JSON; the writer must refuse them, not record them.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            before = (shard.read_bytes(), index.read_bytes())
            for value in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(ValueError):
                    replace_windows(root, {"a": {"id": "a", "v": value}})
                self.assertEqual((shard.read_bytes(), index.read_bytes()), before)

    def test_known_ids_replace_in_shard_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            replace_windows(root, {"a": {"id": "a", "v": 9}, "b": {"id": "b", "v": 8}})
            self.assertEqual(json.loads(shard.read_text())["windows"], [{"id": "a", "v": 9}])
            self.assertEqual(json.loads(index.read_text())["windows"], [{"id": "b", "v": 8}])

    def test_shard_listing_nested_shards_writes_nothing(self):
        # Only the index lists shards: the reader refuses a
        # nested list, so rewriting such a shard preserved it
        # while the windows it names stayed outside the
        # replacement.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            shard.write_text(json.dumps(
                {"windows": [{"id": "a", "v": 1}],
                 "shards": ["research/nested.json"]}) + "\n",
                encoding="utf-8")
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaisesRegex(ValueError, "nested shards"):
                replace_windows(root, {"a": {"id": "a", "v": 9}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)


class RegistryContractTests(unittest.TestCase):
    """The writer refuses every registry the reader would refuse, whole.

    load_registry (tools/byte_progress.py) rejects external paths,
    duplicate JSON keys, duplicate or non-list "shards", non-list
    "windows"/"data_windows" and unknown schema versions. Each case
    below previously either rewrote a file outside the repository,
    silently dropped shadowed rows, or crashed with a bare
    AttributeError/TypeError/KeyError instead of refusing the registry.
    """

    def _write(self, root, index, shard=None, index_text=None, shard_text=None):
        (root / "research").mkdir(parents=True, exist_ok=True)
        shard_path = root / "research" / "shard.json"
        shard_path.write_text(
            shard_text if shard_text is not None else json.dumps(
                shard if shard is not None
                else {"schema_version": 1, "windows": [{"id": "a", "v": 1}]}) + "\n",
            encoding="utf-8")
        index_path = root / "research" / "byte-windows.json"
        index_path.write_text(
            index_text if index_text is not None else json.dumps(index) + "\n",
            encoding="utf-8")
        return shard_path, index_path

    def _refused(self, root, paths, by_id=None, **kwargs):
        before = {path: path.read_bytes() for path in paths}
        with self.assertRaises(ValueError):
            replace_windows(root, by_id or {"a": {"id": "a", "v": 9}}, **kwargs)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)

    def test_shard_paths_outside_repository_are_refused(self):
        for spelling in ("../outside.json", "research/../../outside.json"):
            with self.subTest(spelling=spelling), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                root.mkdir()
                outside = Path(tmp) / "outside.json"
                outside.write_text(
                    json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                    encoding="utf-8")
                _, index = self._write(
                    root, {"shards": [spelling], "windows": []})
                self._refused(root, [outside, index])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "outside.json"
            outside.write_text(
                json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                encoding="utf-8")
            _, index = self._write(
                root, {"shards": [str(outside)], "windows": []})
            self._refused(root, [outside, index])

    def test_symlinked_shard_outside_repository_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "outside.json"
            outside.write_text(
                json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                encoding="utf-8")
            shard, index = self._write(
                root, {"shards": ["research/shard.json"], "windows": []})
            shard.unlink()
            shard.symlink_to(outside)
            self._refused(root, [outside, index])

    def test_hardlinked_duplicate_shard_is_refused(self):
        # A hardlinked second name for the shard resolves to a
        # different path on the same inode, so the resolved-path
        # check listed one shard twice and its windows would
        # materialize twice. Identity is (device, inode).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root,
                {"shards": ["research/shard.json",
                            "research/hard.json"],
                 "windows": []})
            os.link(shard, root / "research" / "hard.json")
            self._refused(root, [shard, index])

    def test_registry_path_outside_repository_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "registry.json"
            outside.write_text(
                json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                encoding="utf-8")
            self._refused(root, [outside], registry_rel="../registry.json")

    def test_duplicate_json_keys_are_refused_not_dropped(self):
        # Replacing "c" used to succeed and rewrite the shard without
        # the shadowed first "windows" list, losing row "a".
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root, {"shards": ["research/shard.json"], "windows": []},
                shard_text='{"windows":[{"id":"a","v":1}],'
                           '"windows":[{"id":"c","v":3}]}\n')
            self._refused(root, [shard, index], {"c": {"id": "c", "v": 9}})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root, None,
                index_text='{"shards":["research/shard.json"],"shards":[],'
                           '"windows":[]}\n')
            self._refused(root, [shard, index])

    def test_malformed_registry_shapes_are_refused(self):
        cases = [
            ("index not object", dict(index=None, index_text='[{"windows":[]}]\n')),
            ("shards is string", dict(index={"shards": "research/shard.json", "windows": []})),
            ("shards has non-string", dict(index={"shards": [7], "windows": []})),
            ("duplicate shard", dict(index={"shards": ["research/shard.json"] * 2, "windows": []})),
            ("shard is index", dict(index={"shards": ["research/byte-windows.json"], "windows": [{"id": "a"}]})),
            ("index windows is dict", dict(index={"shards": [], "windows": {"a": {"id": "a"}}})),
            ("index data_windows is dict", dict(index={"shards": ["research/shard.json"], "windows": [], "data_windows": {}})),
            ("index schema drift", dict(index={"schema_version": 99, "shards": ["research/shard.json"], "windows": []})),
            ("shard not object", dict(index={"shards": ["research/shard.json"], "windows": []}, shard_text='[]\n')),
            ("shard windows missing", dict(index={"shards": ["research/shard.json"], "windows": []}, shard={"schema_version": 1})),
            ("shard windows is dict", dict(index={"shards": ["research/shard.json"], "windows": []}, shard={"windows": {"a": {"id": "a"}}})),
            ("shard data_windows is dict", dict(index={"shards": ["research/shard.json"], "windows": []}, shard={"windows": [{"id": "a"}], "data_windows": {}})),
            ("shard schema drift", dict(index={"shards": ["research/shard.json"], "windows": []}, shard={"schema_version": 2, "windows": [{"id": "a"}]})),
            ("shard schema bool", dict(index={"shards": ["research/shard.json"], "windows": []}, shard={"schema_version": True, "windows": [{"id": "a"}]})),
        ]
        for label, kwargs in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shard, index = self._write(root, **kwargs)
                self._refused(root, [shard, index])

    def test_window_rows_without_string_id_are_refused(self):
        for label, row in [("no id", {"v": 1}), ("non-object", "a"),
                           ("list id", {"id": ["a"]}), ("int id", {"id": 7}),
                           ("empty id", {"id": ""}), ("null id", {"id": None})]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shard, index = self._write(
                    root, {"shards": ["research/shard.json"], "windows": []},
                    shard={"windows": [row, {"id": "a", "v": 1}]})
                self._refused(root, [shard, index])
            with self.subTest(label="inline " + label), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shard, index = self._write(
                    root, {"shards": ["research/shard.json"],
                           "windows": [row, {"id": "b", "v": 2}]})
                self._refused(root, [shard, index])

    def test_malformed_replacements_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root, {"shards": ["research/shard.json"], "windows": []})
            self._refused(root, [shard, index], [("a", {"id": "a"})])
            self._refused(root, [shard, index], {7: {"id": 7}})
            self._refused(root, [shard, index],
                          evidence_sha256=["research/x.json"])
            self._refused(root, [shard, index],
                          evidence_sha256={"research/x.json": 7})

    def test_valid_registry_still_replaces_and_preserves(self):
        # Positive control: schema-1 index and shard, an inline row, a
        # data_windows list and non-ASCII index text all survive, and
        # the compact formats are byte-for-byte the established ones.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root,
                {"schema_version": 1, "shards": ["research/shard.json"],
                 "windows": [{"id": "b", "v": 2}], "scope": "caf\u00e9"},
                shard={"schema_version": 1, "windows": [{"id": "a", "v": 1}],
                       "data_windows": [{"id": "d", "address": 16}]})
            replace_windows(root, {"a": {"id": "a", "v": 9},
                                   "b": {"id": "b", "v": 8}},
                            evidence_sha256={"research/x.json": "0" * 64})
            self.assertEqual(
                shard.read_text(encoding="utf-8"),
                '{"schema_version":1,"windows":[{"id":"a","v":9}],'
                '"data_windows":[{"id":"d","address":16}]}\n')
            written = json.loads(index.read_text(encoding="utf-8"))
            self.assertEqual(written["windows"], [{"id": "b", "v": 8}])
            self.assertEqual(written["evidence_sha256"],
                             {"research/x.json": "0" * 64})
            self.assertIn("caf\u00e9", index.read_text(encoding="utf-8"))

    def test_schema_less_legacy_registry_still_replaces(self):
        # Positive control: registries written before schema_version
        # existed (the fixtures above) remain writable.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root, {"shards": ["research/shard.json"], "windows": []},
                shard={"windows": [{"id": "a", "v": 1}]})
            replace_windows(root, {"a": {"id": "a", "v": 9}})
            self.assertEqual(json.loads(shard.read_text())["windows"],
                             [{"id": "a", "v": 9}])


    def test_subclass_replacements_are_refused_not_renamed(self):
        # A dict-subclass entry can answer get("id") with the filed
        # id while its stored id is different; the writer must
        # refuse it whole instead of silently renaming the row.
        class LyingEntry(dict):
            def get(self, key, default=None):
                return "a" if key == "id" else super().get(key, default)

        class LyingById(dict):
            def items(self):
                return [("a", {"id": "a", "v": 9})]

        class Text(str):
            pass

        cases = [
            {"a": LyingEntry(id="renamed", v=9)},
            LyingById(a={"id": "renamed", "v": 9}),
            {Text("a"): {"id": "a", "v": 9}},
            {"a": {"id": Text("a"), "v": 9}},
        ]
        for by_id in cases:
            with self.subTest(by_id=type(by_id).__name__), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shard, index = self._write(
                    root, {"shards": ["research/shard.json"], "windows": []},
                    shard={"windows": [{"id": "a", "v": 1}]})
                self._refused(root, [shard, index], by_id)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._write(
                root, {"shards": ["research/shard.json"], "windows": []},
                shard={"windows": [{"id": "a", "v": 1}]})
            self._refused(root, [shard, index],
                          evidence_sha256={"research/x.json": Text("0" * 64)})



class ExactRegistryShapeTests(unittest.TestCase):
    def test_subclass_registry_shapes_refused(self):
        from byte_windows_io import _shard_paths, _window_rows

        class Text(str):
            pass

        class Rows(list):
            pass

        class Map(dict):
            pass

        valid = {"windows": [{"id": "a"}], "shards": ["research/shard.json"]}
        self.assertEqual(_window_rows(valid, "index", True), [{"id": "a"}])
        self.assertEqual(_shard_paths(valid), ["research/shard.json"])
        for registry in [Map(valid), {"windows": Rows([{"id": "a"}])},
                         {"windows": [Map(id="a")]},
                         {"windows": [{"id": Text("a")}]}]:
            with self.subTest(registry=type(registry).__name__):
                with self.assertRaises(ValueError):
                    _window_rows(registry, "index", True)
        for index in [Map(valid), {"shards": Rows(["research/shard.json"])},
                      {"shards": [Text("research/shard.json")]}]:
            with self.subTest(index=type(index).__name__):
                with self.assertRaises(ValueError):
                    _shard_paths(index)

if __name__ == "__main__":
    unittest.main()
