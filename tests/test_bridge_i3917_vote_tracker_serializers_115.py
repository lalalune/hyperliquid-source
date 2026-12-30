import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-vote-tracker-serializers"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

from byte_progress import compare, load_registry
from elf_index import sections
from replaced_rows import ReplacedRows
from verify_packets import parse_manifest, resolved

TRACKERS = {"withdrawal_row104_a", "withdrawal_row104_b", "validator_set_row48_a", "validator_set_row48_b", "deposit_row136"}
FUNCS = dict(
    withdrawal_row104_a=(0x3683980, 0x3683bc9, "node115-i3917-bridge-vote-tracker-ser-3683980", "0x4186fd0"),
    withdrawal_row104_b=(0x3683bd0, 0x3683e19, "node115-i3917-bridge-vote-tracker-ser-3683bd0", "0x41625c0"),
    validator_set_row48_a=(0x36842c0, 0x3684518, "node115-i3917-bridge-vote-tracker-ser-36842c0", "0x4160910"),
    validator_set_row48_b=(0x3685e30, 0x3686088, "node115-i3917-bridge-vote-tracker-ser-3685e30", "0x41964c0"),
    validator_set_votes_sig=(0x36811f0, 0x3681466, "node115-i3917-bridge-vote-key-state-ser-36811f0", "0x4170970"),
    validator_set_votes_unit=(0x367ee80, 0x367f0f6, "node115-i3917-bridge-vote-key-state-ser-367ee80", "0x416d870"),
    withdrawal_votes_h256=(0x367e750, 0x367e9e8, "node115-i3917-bridge-vote-key-state-ser-367e750", "0x414b670"),
    withdrawal_votes_struct=(0x3680740, 0x3680a06, "node115-i3917-bridge-vote-key-state-ser-3680740", "0x414da30"),
    withdrawal_vote=(0x44d6240, 0x44d6372, "node115-i3917-bridge-withdrawal-vote-ser-44d6240", None),
    buffered_votes_struct=(0x3681900, 0x3681cf6, "node115-i3917-bridge-vote-key-state-buf-ser-3681900", "0x4185510"),
    buffered_votes_h256=(0x367fc60, 0x3680086, "node115-i3917-bridge-vote-key-state-buf-ser-367fc60", "0x4165370"),
    buffered_votes_sig=(0x367f3a0, 0x367f82a, "node115-i3917-bridge-vote-key-state-buf-ser-367f3a0", "0x417e6e0"),
    buffered_votes_unit=(0x367d400, 0x367d88a, "node115-i3917-bridge-vote-key-state-buf-ser-367d400", "0x4182200"),
    buffered_vote=(0x44d5d30, 0x44d5f63, "node115-i3917-bridge-withdrawal-vote-buf-ser-44d5d30", None),
    hsc_policy=(0x420ccf0, 0x420ce28, "node115-i3917-bridge-vote-tracker-hsc-ser-420ccf0", None),
    deposit_row136=(0x3685970, 0x3685bf5, "node115-i3917-bridge-vote-tracker-ser-3685970", "0x4155130"),
    deposit_votes_struct=(0x3682ea0, 0x3683166, "node115-i3917-bridge-vote-key-state-ser-3682ea0", "0x4173a70"),
    deposit_vote=(0x44d39a0, 0x44d3ad2, "node115-i3917-bridge-user-usd-vote-ser-44d39a0", None),
    buffered_deposit_votes_struct=(0x3680340, 0x3680736, "node115-i3917-bridge-vote-key-state-buf-ser-3680340", "0x4149360"),
    buffered_deposit_vote=(0x44d3ae0, 0x44d3d04, "node115-i3917-bridge-user-usd-vote-buf-ser-44d3ae0", None),
)
BUFFERED = [n for n in FUNCS if n.startswith("buffered")]
SHARED_BUF = dict(write_str="0x41c6610", write_uint="0x3d51450", do_reserve_and_handle="0x43bd910")
VALUES = dict(WithdrawalVote=("0x44d6240", "0x44d5d30"), DepositVote=("0x44d39a0", "0x44d3ae0"), HardQuorumPolicy=("0x420ccf0", None))
SHARED = dict(write_map_len="0x3d4f6d0", write_array_len="0x3d50270", write_str="0x41c6110",
              serialize_newtype_variant="0x41ab1d0", write_uint="0x3d517e0", serialize_f64="0x4199450")


def target_body(start, end):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sec = [s for s in sections(image) if s["name"] == ".text"][0]
    off = sec["offset"] + start - sec["address"]
    return image[off:off + end - start]


class TestBridgeI3917VoteTrackerSerializers115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text())

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-vote-tracker-serializers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'buffered_deposit_vote.o.bin', 'buffered_deposit_votes_struct.o.bin', 'buffered_vote.o.bin', 'buffered_votes_h256.o.bin', 'buffered_votes_sig.o.bin', 'buffered_votes_struct.o.bin', 'buffered_votes_unit.o.bin', 'deposit_row136.o.bin', 'deposit_vote.o.bin', 'deposit_votes_struct.o.bin', 'hsc_policy.o.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml.in', 'probe/base/Cargo.toml', 'probe/base/l1_map.control.rs', 'probe/base/src/l1_map.rs', 'probe/base/src/lib.rs', 'probe/lib.rs', 'probe/main.rs', 'records.json', 'register.py', 'validator_set_row48_a.o.bin', 'validator_set_row48_b.o.bin', 'validator_set_votes_sig.o.bin', 'validator_set_votes_unit.o.bin', 'verify.py', 'withdrawal_row104_a.o.bin', 'withdrawal_row104_b.o.bin', 'withdrawal_vote.o.bin', 'withdrawal_votes_h256.o.bin', 'withdrawal_votes_struct.o.bin'])
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 14)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_objects_equal_outside_relocations(self):
        for name, (start, end, _wid, _own) in FUNCS.items():
            body = (PACKET / (name + ".o.bin")).read_bytes()
            rows = self.records["probe"][name]["relocations"]
            nrel = dict(withdrawal_votes_h256=14, withdrawal_votes_struct=13, withdrawal_vote=9, buffered_votes_h256=13,
                        buffered_vote=8, deposit_votes_struct=13, deposit_vote=9, buffered_deposit_vote=8, hsc_policy=8).get(name, 12 if "votes" in name else 11)
            self.assertEqual(len(rows), nrel, name)
            result = compare(body, target_body(start, end), rows)
            self.assertTrue(result["relocation_qualified"], name)
            self.assertEqual(result["non_relocation_bytes"], end - start - 4 * nrel, name)

    def test_callees_shared_and_own(self):
        for name, (_s, _e, _wid, own) in FUNCS.items():
            rows = self.records["probe"][name]["relocations"]
            calls = [r for r in rows if r["type"] == 4]
            checks = set(r["check"] for r in rows)
            self.assertTrue(checks <= {"fde-start", "rodata-literal-equal:1", "rodata-literal-equal:3",
                                      "rodata-literal-equal:4", "rodata-literal-equal:12",
                                      "got-relative-fde:0x2eabb50", "rodata-literal-equal:11"}, name)
            for r in calls:
                value = re.search(r"^<vt_probe::(WithdrawalVote|DepositVote|HardQuorumPolicy) as ", r["symbol"])
                if value:
                    self.assertEqual(r["destination"], VALUES[value.group(1)][1 if name in BUFFERED else 0], name)
                    continue
                if name in BUFFERED and "collect_seq" not in r["symbol"]:
                    key = re.search(r"::(write_str|write_uint|do_reserve_and_handle)[ :]", r["symbol"]).group(1)
                    self.assertEqual(r["destination"], SHARED_BUF[key], (name, key))
                    continue
                if "collect_seq" in r["symbol"]:
                    self.assertEqual(r["destination"], own, name)
                else:
                    key = re.search(r"::(write_[a-z_]+|serialize_newtype_variant|serialize_f64|WithdrawalVote)(?:[ :]|$)", r["symbol"]).group(1)
                    if key == "WithdrawalVote":
                        self.assertEqual(r["destination"], "0x44d6240", name)
                        continue
                    self.assertEqual(r["destination"], SHARED[key], (name, key))
        owns = [f[3] for f in FUNCS.values() if f[3]]
        self.assertEqual(len(set(owns)), len(owns))

    def test_call_chain(self):
        chain = self.records["call_chain"]
        self.assertEqual(chain["validator_set_row48_a"]["calls"], "0x36811f0")
        self.assertEqual(chain["validator_set_row48_b"]["calls"], "0x367ee80")
        self.assertEqual(chain["withdrawal_row104_b"]["calls"], "0x367e750")
        self.assertEqual(chain["withdrawal_row104_a"]["calls"], "0x3680740")
        self.assertEqual(chain["validator_set_row48_a_buffered"]["calls"], "0x367f3a0")
        self.assertEqual(chain["validator_set_row48_b_buffered"]["calls"], "0x367d400")
        self.assertEqual(chain["withdrawal_row104_b_buffered"]["calls"], "0x367fc60")
        self.assertEqual(chain["withdrawal_row104_a_buffered"]["calls"], "0x3681900")
        self.assertEqual(chain["deposit_row136"]["calls"], "0x3682ea0")
        self.assertEqual(chain["deposit_row136_buffered"]["calls"], "0x3680340")
        for name in BUFFERED:
            self.assertEqual(self.records["probe"][name]["build"], "control_inlined_writers", name)

    def test_h256_hex_writer(self):
        rows = self.records["probe"]["withdrawal_votes_h256"]["relocations"]
        got = [r for r in rows if r["type"] == 9]
        self.assertEqual([(r["symbol"], r["check"]) for r in got], [("impl_serde::serialize::to_hex_raw", "got-relative-fde:0x2eabb50")])
        self.assertEqual(self.records["probe"]["withdrawal_votes_h256"]["build"], "probe_inline_newtype")

    def test_negative_controls_differ(self):
        for key in ("control_no_adapter", "control_inlined_writers"):
            for name, (start, end, _wid, _own) in FUNCS.items():
                if (key == "control_no_adapter" and (name.endswith("_vote") or name == "hsc_policy")) or name in BUFFERED:
                    continue
                c = self.records[key][name]
                self.assertGreater(c["non_relocation_differences"], 0, (key, name))
                self.assertNotEqual(c["bytes"], end - start, (key, name))

    def test_buffered_controls_differ(self):
        for name in BUFFERED:
            start, end = FUNCS[name][:2]
            c = self.records["control_outlined_writers"][name]
            self.assertGreater(c["non_relocation_differences"], 0, name)
            self.assertNotEqual(c["bytes"], end - start, name)

    def test_registered_windows(self):
        registry = load_registry(ROOT)
        reg, chain = dict((w["id"], w) for w in registry["windows"]), ReplacedRows(ROOT, registry)
        # RE-011 relocations wave 1 re-points some of these windows at its own placed.bin; it
        # snapshots the replaced source in previous.json, which must be this packet build.
        wave1 = ROOT / "research/work-items/RE-011-i3917-bridge-relocations-wave1"
        prev = dict((p["id"], p) for p in json.loads((wave1 / "previous.json").read_text())) if (wave1 / "previous.json").exists() else dict()
        rel = PACKET.relative_to(ROOT).as_posix()
        for name, (start, end, wid, _own) in FUNCS.items():
            w = reg[wid]
            # The tracker writers moved to l1-shared: RE-001-node115-raw-signature-tracker-owner.
            self.assertEqual((w["start"], w["end"], w["component"]), (start, end, "l1-shared" if name in TRACKERS else "bridge"))
            self.assertNotIn("dependency", w)
            # RE-011-i3917-bridge-relocations-final filled the rows that this packet or wave 1 had left with open fields.
            w = chain.pinned(w, lambda old: (old.get("relocations") or {}).get("path") == rel + "/records.json" or old["source"]["path"].startswith(wave1.relative_to(ROOT).as_posix()))
            if (w.get("relocations") or {}).get("path") == rel + "/records.json":
                self.assertEqual(w["relocations"]["pointer"], ["probe", name, "relocations"])
                continue
            p = prev[wid]
            self.assertEqual(p["source_path"], rel + "/" + name + ".o.bin", wid)
            self.assertEqual(p["source_body_sha256"], hashlib.sha256((PACKET / (name + ".o.bin")).read_bytes()).hexdigest(), wid)
            self.assertEqual((p["start"], p["end"]), (start, end), wid)


if __name__ == "__main__":
    unittest.main()
