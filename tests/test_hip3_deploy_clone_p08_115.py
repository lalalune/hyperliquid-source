"""RE-005-node115-p08-hip3-deploy-clone: the committed body against #115 0x5201f30 (extent-mismatch near miss)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-005-node115-p08-hip3-deploy-clone"
SHARD = ROOT / "research/byte-windows/rust-core-p08-hip3-deploy-clone.json"


def load():
    spec = importlib.util.spec_from_file_location("p08_hip3_build", P / "build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Hip3DeployClone(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-p08-hip3-deploy-clone/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'bodies.json', 'build.py', 'compare.json', 'harness.patch', 'offline.log'])
        for line in (P / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((P / name).read_bytes()).hexdigest(), digest, name)

    def test_window(self):
        (live,) = json.loads(SHARD.read_text())["windows"]
        w = live
        while "prior_candidate" in w:
            w = w["prior_candidate"]
        self.assertEqual((w["id"], w["target_body_sha256"]), (live["id"], live["target_body_sha256"]))
        body = (P / "bodies.bin").read_bytes()
        self.assertEqual((w["start"], w["end"], w["comparison_mode"]), (0x5201F30, 0x52037D0, "extent-mismatch"))
        self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]), (len(body), hashlib.sha256(body).hexdigest()))
        self.assertIn("unmatched same-extent candidate", w["label"])
        self.assertNotIn("relocations", w)

    def test_compare(self):
        mod = load()
        res = json.loads((P / "compare.json").read_text())
        body = (P / "bodies.bin").read_bytes()
        a = mod.norm(body, 0)
        self.assertEqual(len(a), res["build"]["instructions"])
        self.assertEqual((len(body), res["target"]["bytes"]), (6296, 6304))
        self.assertEqual(res["equal_masked_instructions"], 1328)
        self.assertEqual([(h["build"], h["node"]) for h in res["hunks"]],
                         [(["test r15, r15", "jle N"], ["lea rax, [r15*N]", "test rax, rax", "je N"])])
        if mod.ELF.exists():
            img = mod.ELF.read_bytes()
            if hashlib.sha256(img).hexdigest() == mod.SHA:
                from elftools.elf.elffile import ELFFile
                import io
                t = ELFFile(io.BytesIO(img)).get_section_by_name(".text")
                off = mod.START - t["sh_addr"] + t["sh_offset"]
                target = img[off:off + mod.END - mod.START]
                self.assertEqual(hashlib.sha256(target).hexdigest(), res["target"]["sha256"])
                self.assertEqual(len(mod.norm(target, mod.START)), res["target"]["instructions"])


if __name__ == "__main__":
    unittest.main()
