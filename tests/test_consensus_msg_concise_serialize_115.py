import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-msg-concise-serialize"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402


spec = importlib.util.spec_from_file_location("msg_concise_verify", PACKET / "verify.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def target_body(start, end):
    from elf_index import sections
    data = NODE.read_bytes()
    for s in sections(data):
        if s["address"] and s["address"] <= start and end <= s["address"] + s["size"]:
            return data[s["offset"] + start - s["address"]:s["offset"] + end - s["address"]]
    raise ValueError(hex(start))


class MsgConciseSerialize115(unittest.TestCase):
    def setUp(self):
        self.rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-msg-concise-serialize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'REPLAY.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/build.rs', 'harness/app/src/main.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_archive_has_no_target_bytes_in_relocation_fields(self):
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), self.rec["source_body_sha256"])
        self.assertEqual(len(self.body), 430)
        self.assertEqual([r["offset"] for r in self.rec["relocations"]], [39, 63, 70, 91, 115, 122, 146, 170, 177, 201, 225, 232, 256, 276, 283, 307, 331, 338, 362, 386, 393, 417])
        for r in self.rec["relocations"]:
            self.assertEqual(self.body[r["offset"]:r["offset"] + 4], bytes(4))

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_relocation_qualified_and_mutations(self):
        actual = target_body(self.rec["start"], self.rec["end"])
        fields = self.rec["relocations"]
        res = compare(self.body, actual, fields)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual((res["equal_non_relocation_bytes"], res["non_relocation_bytes"]), (342, 342))
        masked = set(o for f in fields for o in range(f["offset"], f["offset"] + 4))
        for i in range(len(self.body)):
            bad = bytearray(self.body)
            bad[i] ^= 0x80
            self.assertEqual(compare(bytes(bad), actual, fields)["relocation_qualified"], i in masked, i)

    def test_record_replay_allows_only_harness_link_placement(self):
        original = json.loads((PACKET / "records.json").read_text())
        live = copy.deepcopy(original)
        call_indices = [3, 6, 9, 12, 15, 18, 21]
        # Observed in the Linux replay: same #115 destinations and normalized
        # harness body, different placement of the seven host monomorphizations.
        addresses = [0x1dcf0, 0x1de40, 0x1e0e0, 0x1df90, 0x1da50, 0x1dba0, 0x1d900]
        notes = live["records"][0]["destinations"]
        for i, address in zip(call_indices, addresses):
            notes[i] = notes[i].rsplit(" at ", 1)[0] + " at " + hex(address)
        expected = verifier.record_without_link_addresses(original)
        self.assertEqual(verifier.record_without_link_addresses(live), expected)
        self.assertNotEqual(live, original)
        # A later packet registered the seven callee FDEs; the note then names
        # the live window. That is registry state, not a change in evidence.
        registered = copy.deepcopy(live)
        for i in call_indices:
            line = registered["records"][0]["destinations"][i]
            callee = line.split(" call ", 1)[1].split(":", 1)[0][2:]
            line = line.replace("(not registered)", "(registered as node115-re008-json-writers-%s)" % callee)
            registered["records"][0]["destinations"][i] = line
        self.assertEqual(verifier.record_without_link_addresses(registered), expected)
        for status in ("registered", "registered as ", "registered as node115-x; y", "unregistered"):
            bad = copy.deepcopy(live)
            bad_notes = bad["records"][0]["destinations"]
            bad_notes[3] = bad_notes[3].replace("(not registered)", "(%s)" % status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                verifier.record_without_link_addresses(bad)
        # Normalization must not mutate either input or conceal target evidence.
        self.assertEqual(original, json.loads((PACKET / "records.json").read_text()))
        for i, note in enumerate(notes):
            bad = copy.deepcopy(live)
            if i in call_indices:
                changed = note.replace("call 0x", "call 0x1", 1)
            else:
                changed = note + " CORRUPTED"
            bad["records"][0]["destinations"][i] = changed
            with self.subTest(destination=i):
                self.assertNotEqual(verifier.record_without_link_addresses(bad), expected)
        for field in ("source_body_sha256", "target_body_sha256", "start", "end"):
            bad = copy.deepcopy(live)
            bad["records"][0][field] = "CORRUPTED"
            with self.subTest(field=field):
                self.assertNotEqual(verifier.record_without_link_addresses(bad), expected)
        bad = copy.deepcopy(live)
        bad["records"][0]["relocations"][0]["addend"] += 1
        self.assertNotEqual(verifier.record_without_link_addresses(bad), expected)
        for suffix in (hex(addresses[0]), "0x0", "invalid"):
            bad = copy.deepcopy(live)
            bad_notes = bad["records"][0]["destinations"]
            bad_notes[6] = bad_notes[6].rsplit(" at ", 1)[0] + " at " + suffix
            with self.subTest(host=suffix), self.assertRaises(ValueError):
                verifier.record_without_link_addresses(bad)

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 1 window, 430 B", r.stdout)


if __name__ == "__main__":
    unittest.main()
