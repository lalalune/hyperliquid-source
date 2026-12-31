import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-arbitrum-contract-registry"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections
from verify_packets import parse_manifest, resolved

FUNCS = dict(
    contract_addresses=(0x154d390, 0x154e96a, 90, "node115-i3917-bridge-arbitrum-contract-registry-154d390"),
    outer_fold=(0x155c8d0, 0x155ca52, 6, "node115-i3917-bridge-cid-registry-chain-fold-155c8d0"),
    inner_fold=(0x155cd10, 0x155cec7, 12, "node115-i3917-bridge-cid-registry-row-fold-155cd10"),
    evm_chain_display=(0x1603620, 0x160371d, 23, "node115-i3917-bridge-evm-chain-display-1603620"),
    from_iter=(0x1533a00, 0x1533d31, 17, "node115-i3917-bridge-cid-registry-row-collect-1533a00"),
    outer_collect=(0x1533700, 0x15339f8, 20, "node115-i3917-bridge-cid-registry-chain-collect-1533700"),
)
BUILD = dict(from_iter="lto", outer_collect="lto")


def target_body(start, end):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sec = [s for s in sections(image) if s["name"] == ".text"][0]
    off = sec["offset"] + start - sec["address"]
    return image[off:off + end - start]


class TestBridgeI3917ArbitrumContractRegistry115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text())

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-arbitrum-contract-registry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'chain_names.py', 'contract_addresses.o.bin', 'control/Cargo.lock', 'control/Cargo.toml', 'control/probe.rs', 'evm_chain_display.o.bin', 'fde_sizes.py', 'from_iter.o.bin', 'inner_fold.o.bin', 'lto/Cargo.lock', 'lto/Cargo.toml', 'lto/lib.rs', 'lto/main.rs', 'offline.log', 'outer_collect.o.bin', 'outer_fold.o.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/ext/Cargo.toml', 'probe/ext/lib.rs', 'probe/probe.rs', 'records.json', 'register.py', 'verify.py'])
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 12)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_objects_equal_outside_relocations(self):
        for name, (start, end, nrel, _wid) in FUNCS.items():
            body = (PACKET / (name + ".o.bin")).read_bytes()
            rows = self.records[BUILD.get(name, "probe")][name]["relocations"]
            self.assertEqual(len(rows), nrel, name)
            result = compare(body, target_body(start, end), rows)
            self.assertTrue(result["relocation_qualified"], name)
            self.assertEqual(result["non_relocation_bytes"], end - start - 4 * nrel, name)

    def test_every_field_has_a_check(self):
        rows = self.records["probe"]["contract_addresses"]["relocations"]
        kinds = sorted(set(r["check"].split(":")[0] for r in rows))
        self.assertEqual(kinds, ["fde-start", "fde-start-fnptr", "got-import", "got-relative-data",
                                 "got-relative-fde", "location-cid", "location-equal", "plt",
                                 "rodata-literal-equal", "static-data", "vtable-shape-equal"])
        inner = dict((r["symbol"], r["destination"]) for r in self.records["probe"]["inner_fold"]["relocations"])
        self.assertEqual(inner["ext::short_key"], "0x64dff40")
        self.assertEqual(inner["ext::parse_h160"], "0x64e0b88")

    def test_display_jump_table_and_names(self):
        rows = self.records["probe"]["evm_chain_display"]["relocations"]
        kinds = [r["check"].split(":")[0] for r in rows]
        self.assertEqual(kinds.count("jump-table-equal"), 1)
        self.assertEqual(kinds.count("rodata-literal-equal"), 11)
        self.assertEqual([r["destination"] for r in rows if r["type"] == 9], ["0x64df720"] * 11)

    def test_negative_control_differs(self):
        control = self.records["control"]["contract_addresses"]
        self.assertGreater(control["non_relocation_differences"], 0)
        self.assertNotEqual(control["bytes"], 0x154e96a - 0x154d390)
        self.assertGreater(self.records["control"]["from_iter"]["non_relocation_differences"], 0)
        self.assertGreater(self.records["control"]["outer_collect"]["non_relocation_differences"], 0)

    def test_lto_sort_call_through_got(self):
        rows = self.records["lto"]["from_iter"]["relocations"]
        sort = [r for r in rows if "driftsort_main" in r["symbol"]]
        self.assertEqual([(r["type"], r["destination"], r["check"]) for r in sort],
                         [(9, "0x64e0e78", "got-relative-fde:0x152d9b0")])
        calls = dict((r["destination"], r["check"]) for r in rows if r["type"] == 4)
        self.assertIn("0x155cd10", calls)
        rows = self.records["lto"]["outer_collect"]["relocations"]
        sort = [r for r in rows if "driftsort_main" in r["symbol"]]
        self.assertEqual([(r["type"], r["destination"], r["check"]) for r in sort],
                         [(9, "0x64e0e90", "got-relative-fde:0x152dd30")])
        self.assertIn("0x155c8d0", [r["destination"] for r in rows if r["type"] == 4])

    def test_registry_windows(self):
        windows = load_registry(ROOT)["windows"]
        for name, (start, end, _n, wid) in FUNCS.items():
            hits = [w for w in windows if w["start"] < end and start < w["end"]]
            self.assertEqual([w["id"] for w in hits], [wid])
            self.assertEqual(hits[0]["component"], "bridge")
            self.assertEqual(hits[0].get("dependency"), "rust-alloc" if name in BUILD else None, name)


if __name__ == "__main__":
    unittest.main()
