"""The peer-comparison reader refuses malformed overlap accounting whole."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import peer_comparisons as pc

OVERLAP = ROOT / pc.OVERLAP
DIGEST = "a" * 64


def live():
    return json.loads(OVERLAP.read_text(encoding="utf-8"))


def owned_for(data):
    owned = {}
    for packet in data["packets"]:
        for row in packet["rows"]:
            if row["registered_exact"]:
                start, end = int(row["start"], 16), int(row["end"], 16)
                owned[(start, end)] = {
                    "id": row["registered_exact"][0], "start": start, "end": end,
                    "target": "node115", "target_body_sha256": DIGEST,
                    "source": {"body_sha256": DIGEST},
                }
    return owned


class PeerComparisonsValidation(unittest.TestCase):
    def refused(self, mutate):
        """A mutated accounting is refused and its file stays byte-identical."""
        data = live()
        mutate(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / pc.OVERLAP
            path.parent.mkdir(parents=True)
            raw = json.dumps(data).encode()
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                pc.corroborated_rows(Path(tmp), owned_for(live()))
            self.assertEqual(path.read_bytes(), raw)

    def refused_raw(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / pc.OVERLAP
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                pc.corroborated_rows(Path(tmp), owned_for(live()))
            self.assertEqual(path.read_bytes(), raw)

    def test_live_accounting_corroborates_every_registered_row(self):
        before = OVERLAP.read_bytes()
        accepted = pc.corroborated_rows(ROOT, owned_for(live()))
        self.assertEqual(len(accepted), 240)
        self.assertEqual(OVERLAP.read_bytes(), before)

    def test_missing_accounting_or_no_owned_bodies_stays_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pc.corroborated_rows(Path(tmp), owned_for(live())), {})
        self.assertEqual(pc.corroborated_rows(ROOT, {}), {})

    def test_registered_exact_must_be_a_list_not_a_substring(self):
        # A bare string made `owner_id in registered_exact` a substring
        # test, corroborating rows that never named the owner.
        def mutate(data):
            row = data["packets"][0]["rows"][0]
            row["registered_exact"] = "xx" + row["registered_exact"][0] + "yy"
        self.refused(mutate)

    def test_duplicate_keys_and_non_json_numbers_refused(self):
        raw = OVERLAP.read_bytes()
        self.refused_raw(raw.replace(b'"packets"', b'"packets": [], "packets"', 1))
        self.refused_raw(raw.replace(b"81013", b"NaN", 1))
        self.refused_raw(raw.replace(b"81013", b"1e999", 1))
        self.refused_raw(b'{"registry": "x", "registry_node115_windows": 0,'
                         b' "packets": [], "note": "\xff"}')

    def test_buffer_subclass_spelling_refused(self):
        class LyingBytes(bytes):
            def __bytes__(self):
                return b'{"registry": "x", "packets": []}'

        class LyingBytearray(bytearray):
            def __bytes__(self):
                return b'{"registry": "x", "packets": []}'

        for bad in (LyingBytes(b"{}"), LyingBytearray(b"{}")):
            with self.assertRaises(ValueError):
                pc._loads(bad)
        self.assertEqual(pc._loads(bytearray(b'{"a": 1}')), {"a": 1})
        self.assertEqual(pc._loads(b'{"a": 1}'), {"a": 1})

    def test_address_spellings_int_would_tolerate_refused(self):
        for spelling in ("0x35_bf3c0", "+0x35bf3c0", " 0x35bf3c0", "35bf3c0"):
            def mutate(data, spelling=spelling):
                data["packets"][0]["rows"][0]["start"] = spelling
            self.refused(mutate)

    def test_row_extent_and_size_must_agree(self):
        self.refused(lambda d: d["packets"][0]["rows"][0].update(size=1))
        self.refused(lambda d: d["packets"][0]["rows"][0].update(
            end=d["packets"][0]["rows"][0]["start"]))
        self.refused(lambda d: d["packets"][0]["rows"][0].update(
            packet_raw_equal=1))

    def test_listings_alone_are_enough_to_corroborate(self):
        # The wave 5 and wave 8 census controls write only these fields.
        def accounting(row=(), **top):
            return dict(packets=[{"work_item": "RE-006-example", "rows": [
                dict(start="0x10", end="0x20", registered_exact=["owner"], **dict(row))]}], **top)
        self.assertEqual(pc.validate_overlap(accounting()),
                         [("RE-006-example", 16, 32, ["owner"])])
        for bad in (accounting(registry=""), accounting(registry=1),
                    accounting(registry_node115_windows=-1),
                    accounting(row={"size": 15}), accounting(row={"size": 16.0})):
            with self.assertRaises(ValueError):
                pc.validate_overlap(bad)

    def test_duplicate_packet_and_row_refused(self):
        self.refused(lambda d: d["packets"].append(copy.deepcopy(d["packets"][0])))
        def duplicate_row(data):
            packet = data["packets"][0]
            packet["rows"].append(copy.deepcopy(packet["rows"][0]))
            packet["windows"] += 1
            packet["bytes"] += packet["rows"][0]["size"]
            packet["already_registered_windows"] += 1
            packet["already_registered_bytes"] += packet["rows"][0]["size"]
        self.refused(duplicate_row)

    def test_packet_counts_must_match_their_rows(self):
        self.refused(lambda d: d["packets"][0].update(windows=99))
        self.refused(lambda d: d["packets"][0].update(already_registered_bytes=0))
        self.refused(lambda d: d["packets"][0].update(net_new=[]))
        # Same count, different range: net_new names the unregistered
        # rows, so a respelled claim about which window is new refuses.
        self.refused(lambda d: d["packets"][0].update(
            net_new=["0x1000..0x1010"]))
        self.refused(lambda d: d["packets"][0].update(
            already_registered_source_sha_equal_target_windows=99))

    def test_owned_bodies_refuses_duplicate_interval(self):
        window = {"id": "node115-a", "target": "node115", "start": 16, "end": 32}
        registry = {"windows": [window, {**window, "id": "node115-b"}]}
        with self.assertRaises(ValueError):
            pc.owned_bodies(ROOT, "node115-", registry)

    def test_owned_bodies_keeps_valid_selection(self):
        windows = [
            {"id": "node115-a", "target": "node115", "start": 16, "end": 32},
            {"id": "node115-b", "target": "node115", "start": 32, "end": 48,
             "comparison_mode": "extent-mismatch"},
            {"id": "other-c", "target": "visor", "start": 48, "end": 64},
        ]
        owned = pc.owned_bodies(ROOT, "node115-", {"windows": windows})
        self.assertEqual(list(owned), [(16, 32)])
        for bad in ({"windows": {}}, {"windows": [{"id": "x"}]},
                    {"windows": [{**windows[0], "start": True}]},
                    {"windows": [{**windows[0], "end": 16}]}):
            with self.assertRaises(ValueError):
                pc.owned_bodies(ROOT, "node115-", bad)

    def test_same_source_and_repeats_body_stay_predicates(self):
        owner = {"id": "node115-a", "start": 16, "end": 32,
                 "target_body_sha256": DIGEST, "source": {"body_sha256": DIGEST}}
        self.assertTrue(pc.same_source(owner, DIGEST))
        self.assertFalse(pc.same_source(owner, "not-a-digest"))
        self.assertFalse(pc.same_source({**owner, "prior_candidate": "x"}, "b" * 64))
        self.assertFalse(pc.same_source("x", DIGEST))
        owned = {(16, 32): owner}
        packet = {"target_sha256": pc.NODE115}
        row = {"start": 16, "end": 32, "target_body_sha256": DIGEST,
               "source_size": 16, "source_body_sha256": DIGEST,
               "comparison": {"bytes": 16, "relocation_qualified": True}}
        self.assertTrue(pc.repeats_body(owned, packet, row))
        self.assertFalse(pc.repeats_body(owned, packet, "row"))
        self.assertFalse(pc.repeats_body(
            owned, packet, {**row, "comparison": {"bytes": True,
                                                  "relocation_qualified": True}}))
        self.assertFalse(pc.repeats_body(
            owned, packet,
            {**row, "comparison": {"bytes": 16, "relocation_qualified": False,
                                   "non_relocation_difference_offsets": [1, 1]}}))



class ExactPeerSpellingsTest(unittest.TestCase):
    def test_address_digest_names_require_exact_shapes(self):
        class Text(str): pass
        class Names(list): pass
        with self.assertRaises(ValueError):
            pc._address(Text("0x10"), "row start")
        with self.assertRaises(ValueError):
            pc._names(Names(["a"]), "registered_exact")
        with self.assertRaises(ValueError):
            pc._names([Text("a")], "registered_exact")
        self.assertFalse(pc._is_digest(Text(DIGEST)))
        self.assertEqual(pc._address("0x10", "row start"), 16)
        self.assertEqual(pc._names(["a"], "registered_exact"), ["a"])
        self.assertTrue(pc._is_digest(DIGEST))

if __name__ == "__main__":
    unittest.main()
