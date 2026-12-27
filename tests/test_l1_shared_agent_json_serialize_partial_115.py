"""RE-010 #3914: node #115 MainAgent / ExtraAgent pretty-JSON serializers rebuild is PARTIAL: same sizes, tag reload differs."""
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-json-serialize-partial"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
EXPECTED = dict(
    ExtraAgent=dict(diff_lines=20, diff_lines_branch_labels_masked=16, rebuild_bytes=773, rebuild_insns=192,
                    target_bytes=773, target_insns=192),
    MainAgent=dict(diff_lines=57, diff_lines_branch_labels_masked=11, rebuild_bytes=709, rebuild_insns=174,
                   target_bytes=709, target_insns=173))
SPANS = ((0x3be9170, 0x3be9435), (0x3be99b0, 0x3be9cb5))


class AgentJsonSerializePartial115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), EXPECTED)

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(records["comparison"], EXPECTED)
        spans = tuple((f["fde"]["start"], f["fde"]["end"]) for f in records["functions"].values())
        self.assertEqual(spans, SPANS)

    def test_entry_anchors_and_corruptions(self):
        from importlib.util import module_from_spec, spec_from_file_location

        node = ROOT / "artifacts/node/115/hl-node"
        if not node.exists():
            self.skipTest("node #115 artifact is unavailable")
        spec = spec_from_file_location("agent_json_replay", PACKET / "verify.py")
        replay = module_from_spec(spec)
        spec.loader.exec_module(replay)
        image = bytearray(node.read_bytes())
        self.assertEqual(replay.digest(image), replay.SHA)
        secs = replay.sections(bytes(image))
        fdes = replay.eh_frame_records(image, secs)[1]
        callers = {"MainAgent": 0x3be9170, "ExtraAgent": 0x3be99b0}
        _, bodies = replay.check_image(image, secs, fdes, callers)
        self.assertEqual({a: (len(b), replay.digest(b)) for a, b in bodies.items()}, {
            0x46576f0: (254, "237caae9f9d14b02a35141e057c1d9f46226de59d0489083ab292105d4b7994a"),
            0x4663600: (322, "7296a735262a3bae4dc698843852b2441854fce52ca99c58a0c5e4b31deb3658"),
        })
        # Change each caller's entry destination and the two distinct value writers.
        text, = [s for s in secs if s["name"] == ".text"]
        for va in (0x3be91dc, 0x3be9a20, 0x3be9a5f, 0x4657755, 0x4663675):
            with self.subTest(va=hex(va)):
                off = va - text["address"] + text["offset"]
                image[off] ^= 1
                try:
                    with self.assertRaisesRegex(ValueError, "destination"):
                        replay.check_image(image, secs, fdes, callers)
                finally:
                    image[off] ^= 1
        for va, body in bodies.items():
            fields = replay.ENTRIES[va][1]
            with self.assertRaisesRegex(ValueError, "non-operand drift"):
                replay.check_fields(body, bytes([body[0] ^ 1]) + body[1:], fields)
            with self.assertRaisesRegex(ValueError, "size drift"):
                replay.check_fields(body, body[:-1], fields)

    def test_link_fields_and_snapshot_corruption(self):
        from contextlib import redirect_stderr
        from importlib.util import module_from_spec, spec_from_file_location
        from io import StringIO
        import struct

        node = ROOT / "artifacts/node/115/hl-node"
        if not node.exists():
            self.skipTest("node #115 artifact is unavailable")
        spec = spec_from_file_location("agent_json_link", PACKET / "verify.py")
        replay = module_from_spec(spec)
        spec.loader.exec_module(replay)
        data = bytearray(node.read_bytes())
        self.assertEqual(replay.digest(data), replay.SHA)
        secs = replay.sections(bytes(data))
        fdes = replay.eh_frame_records(data, secs)[1]
        callers = {k: start for k, start, *_ in replay.TARGETS}
        bodies = {k: replay.read(data, secs, start, end - start) for k, start, end, _ in replay.TARGETS}

        def check():
            replay.check_link_fields(data, secs, fdes, bodies, callers)

        check()
        for name, body in bodies.items():
            for off in replay.got_fields(name, False) + replay.LOCATION_FIELDS[name]:
                with self.subTest(name=name, offset=off):
                    body[off] ^= 1
                    try:
                        with self.assertRaisesRegex(ValueError, "wrong shared destination"):
                            check()
                    finally:
                        body[off] ^= 1
        section, = [s for s in secs if s["name"] == ".data.rel.ro"]
        for addr, _, _ in replay.LOCATIONS:
            for field in (16, 20):
                off = addr - section["address"] + section["offset"] + field
                data[off] ^= 1
                try:
                    with self.assertRaisesRegex(ValueError, "wrong caller panic location"):
                        check()
                finally:
                    data[off] ^= 1
        dyn, = [s for s in secs if s["name"] == ".rela.dyn"]
        for idx, (addr, _, _) in enumerate(struct.iter_unpack("<QQq", replay.table(data, secs, ".rela.dyn"))):
            if addr == 0x64df508:
                off = dyn["offset"] + idx * 24 + 16
                data[off] ^= 1
                try:
                    with self.assertRaisesRegex(ValueError, "wrong memcpy import"):
                        check()
                finally:
                    data[off] ^= 1
                break
        else:
            self.fail("missing memcpy GLOB_DAT")

        saved = (PACKET / "body.bin").read_bytes()
        current = bytearray(saved)
        pos = 0
        with redirect_stderr(StringIO()):
            for name, start, end, _ in replay.TARGETS:
                for kind, fields in (("got", replay.got_fields(name, True)),
                                     ("location", replay.LOCATION_FIELDS[name])):
                    for off in fields:
                        current[pos + off] ^= 1
                        with self.assertRaisesRegex(ValueError, "inconsistent %s layout" % kind):
                            replay.compare_snapshot(saved, current)
                        current[pos + off] ^= 1
                current[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "non-operand drift"):
                    replay.compare_snapshot(saved, current)
                current[pos] ^= 1
                pos += end - start

    def test_manifest_binds_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agent-json-serialize-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/util/Cargo.toml', 'harness/util/src/lib.rs', 'link-fields/README.md', 'link-fields/offline.log', 'offline.log', 'records.json', 'verify.py'])
        import hashlib
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_only_rebuilt_probe_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        spans = SPANS
        rows = [w for w in as_registered(load_registry(ROOT)["windows"], "RE-001-main-agent-json-3be9170") if w.get("target") == "node115"
                and any(w["start"] < end and w["end"] > start for start, end in spans)]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows), list(spans))
        for row in rows:
            self.assertEqual(row["component"], "l1-shared")
            self.assertEqual(row["source"]["path"], "research/work-items/RE-001-main-agent-json-3be9170/bodies.bin")
            self.assertEqual(row["evidence"], "research/work-items/RE-001-main-agent-json-3be9170/census.json")


if __name__ == "__main__":
    unittest.main()
