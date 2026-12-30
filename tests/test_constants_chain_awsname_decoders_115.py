"""Which copies of the unit-enum decoders decode Chain or AwsName (#11362, #3909)."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-chain-awsname-decoders"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path[:0] = [str(ROOT / "tools"), str(OWNERS)]
import byte_progress  # noqa: E402
import moved  # noqa: E402

spec = importlib.util.spec_from_file_location("chain_awsname_decoders", PACKET / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
CHAIN = [0x14BCBE0, 0x14BDC30, 0x2674E40, 0x268FCC0, 0x268FE60, 0x26900F0, 0x467F590, 0x467FC30, 0x467FEC0, 0x4680060,
         0x57C23C0, 0x57C26F0, 0x57C2930]
AWS = 0x14BCEB0


@unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary required")
class ChainAwsNameDecoders115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = V.M.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.expected = V.variants()
        cls.windows = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115"]

    def check(self, copies, bodies=None, stored=None):
        return V.check(self.t, stored or self.doc["bodies"], bodies or self.bodies, copies, self.expected)

    def one(self, start):
        return copy.deepcopy([c for c in self.doc["copies"] if c["start"] == hex(start)])

    def test_verdicts(self):
        got = self.check(self.doc["copies"])
        self.assertEqual(got, self.doc["decoders"])
        self.assertEqual([int(v["start"], 16) for v in got if v["type"] == "Chain"], CHAIN)
        self.assertEqual([int(v["start"], 16) for v in got if v["type"] == "AwsName"], [AWS])
        self.assertEqual(len(got), 49)
        self.assertEqual({v["variants"][0][0] for v in got if not v["type"]}, {"accelerated", "borrow", "d", "Na"})

    def test_no_copy_is_left_out(self):
        self.assertEqual(V.census(self.t, self.doc["bodies"], self.bodies, self.doc["copies"]), {c["start"] for c in self.doc["copies"]})

    def test_registry_owner(self):
        by_start = {w["start"]: w for w in self.windows}
        for a in [*CHAIN, AWS]:
            self.assertEqual((by_start[a]["component"], by_start[a].get("dependency")), ("constants", None), hex(a))
        old = {w["start"]: w["component"] for w in moved.restore(self.windows)}
        self.assertEqual({a: old[a] for a in (0x14BCBE0, 0x467F590, 0x2674E40, 0x268FCC0)},
                         {0x14BCBE0: "dex-registry", 0x467F590: "exchange", 0x2674E40: "action-wire", 0x268FCC0: "foundation"})

    # ---- negative controls ----

    def test_control_same_outer_body_of_another_enum(self):
        """0x23c1930 has the body of 0x268fe60; grafting the Chain visitors onto it must fail on the call targets."""
        other, chain = self.one(0x23C1930), self.one(0x268FE60)
        self.assertEqual(self.check(other)[0]["type"], None)
        chain[0].update(start=other[0]["start"], end=other[0]["end"])
        chain[0]["tree"][0]["va"] = other[0]["start"]
        with self.assertRaises(AssertionError):
            self.check(chain)

    def test_control_changed_byte_in_our_body(self):
        s = self.doc["bodies"][self.one(AWS)[0]["tree"][0]["body"]]
        bad = bytearray(self.bodies)
        bad[s["offset"] + 0x100] ^= 1
        with self.assertRaises(AssertionError):
            self.check(self.one(AWS), bytes(bad))
        stored = copy.deepcopy(self.doc["bodies"])
        i = self.one(AWS)[0]["tree"][0]["body"]
        stored[i]["sha256"] = hashlib.sha256(bytes(bad)[s["offset"]:][:s["length"]]).hexdigest()
        with self.assertRaises(AssertionError):
            self.check(self.one(AWS), bytes(bad), stored)

    def test_control_swapped_variant_names(self):
        names = dict(self.expected, AwsName=self.expected["AwsName"][::-1])
        with self.assertRaises(AssertionError):
            V.check(self.t, self.doc["bodies"], self.bodies, self.one(AWS), names)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-chain-awsname-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/alloc_dep/Cargo.toml', 'harness/alloc_dep/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/gc/Cargo.toml', 'harness/gc/src/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertTrue({"README.md", "records.json", "bodies.bin", "verify.py", "offline.log", "harness/Cargo.lock"} <= set(listed))


if __name__ == "__main__":
    unittest.main()
