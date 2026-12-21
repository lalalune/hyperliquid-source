"""Tests for the RE-006 peer-comparison overlap validator."""
import copy
import unittest

from tools.peer_comparisons import validate_overlap


def _valid():
    return {
        "registry": "byte-windows",
        "registry_node115_windows": 1,
        "packets": [{
            "work_item": "RE-006-example",
            "windows": 1,
            "bytes": 16,
            "already_registered_windows": 1,
            "already_registered_bytes": 16,
            "net_new_windows": 0,
            "net_new_bytes": 0,
            "net_new": [],
            "rows": [{
                "start": "0x10",
                "end": "0x20",
                "size": 16,
                "registered_exact": ["RE-001-example"],
            }],
        }],
    }


class _DictSubclass(dict):
    pass


class _ListSubclass(list):
    pass


class _StrSubclass(str):
    pass


class ValidateOverlapTest(unittest.TestCase):
    def test_valid_accounting_unchanged(self):
        self.assertEqual(
            validate_overlap(_valid()),
            [("RE-006-example", 0x10, 0x20, ["RE-001-example"])])

    def test_non_exact_json_shapes_refused(self):
        # isinstance alone accepted each of these: a dict/list/str
        # subclass can answer get/__getitem__/__iter__ differently
        # across the validator's repeated reads, unlike the exact
        # shapes _loads produces.
        variants = []

        data = _valid()
        variants.append(_DictSubclass(data))

        data = _valid()
        data["registry"] = _StrSubclass(data["registry"])
        variants.append(data)

        data = _valid()
        data["packets"] = _ListSubclass(data["packets"])
        variants.append(data)

        data = _valid()
        data["packets"][0] = _DictSubclass(data["packets"][0])
        variants.append(data)

        data = _valid()
        packet = data["packets"][0]
        packet["work_item"] = _StrSubclass(packet["work_item"])
        variants.append(data)

        data = _valid()
        packet = data["packets"][0]
        packet["rows"] = _ListSubclass(packet["rows"])
        variants.append(data)

        data = _valid()
        packet = data["packets"][0]
        packet["rows"][0] = _DictSubclass(packet["rows"][0])
        variants.append(data)

        data = _valid()
        packet = data["packets"][0]
        packet["net_new"] = _ListSubclass(packet["net_new"])
        variants.append(data)

        data = _valid()
        data[_StrSubclass("extra")] = 1
        variants.append(data)

        data = _valid()
        data["packets"][0][_StrSubclass("extra")] = 1
        variants.append(data)

        data = _valid()
        data["packets"][0]["rows"][0][_StrSubclass("extra")] = 1
        variants.append(data)

        for variant in variants:
            with self.subTest(variant=type(variant)):
                with self.assertRaises(ValueError):
                    validate_overlap(copy.deepcopy(variant))


if __name__ == "__main__":
    unittest.main()
