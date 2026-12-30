"""RE-005 #3907. Complete unwind records, not just the prefix through the type base."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3907-codec-unwind-replay"
LIMBS = HERE.parent / "RE-008-node115-consensus-signature-limbs"
V = runpy.run_path(str(HERE / "verify.py"))
S, O = V["scope_rows"], V["owners"]


class CodecFrames115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scope = S.inputs()
        cls.image = V["elf"].load_target()
        cls.frames = V["load_frames"]()
        cls.report = V["inspect"](cls.image, cls.scope, cls.frames)

    def test_active_scope_matches_all_fields(self):
        self.assertEqual(self.report["summary"], {
            "functions": 247, "previous_five": 190, "text_bytes": 123263, "fresh": 64,
            "fde_bytes": 15236, "cfa_bytes": 10697, "object_padding": 34,
            "lsdas": 85, "lsda_bytes": 2486, "negative_filters": 27, "prior_prefixes": 22,
            "sites": 363, "protected": 181, "fresh_text": 48828, "fresh_fields": 664,
            "fresh_raw_equal": 46435, "fresh_fixed_equal": 46172,
        })
        self.assertEqual(V["emit_frames"](self.frames), (HERE / "compiler.jsonl").read_bytes())
        self.assertEqual(V["summary_tsv"](self.report), (HERE / "frames.tsv").read_bytes())
        self.assertEqual(V["sites_tsv"](self.report), (HERE / "call-sites.tsv").read_bytes())
        fresh = {int(x, 16) for x in self.frames}
        prior = S.earlier().keys()
        self.assertEqual((len(prior - self.scope.keys()), len(fresh & prior)), (12, 7))
        self.assertEqual(self.scope.keys() - prior, fresh - prior)

    def test_terminal_specification_is_not_alignment(self):
        short = [r for r in self.report["rows"] if "prior_prefix_bytes" in r]
        self.assertEqual(len(short), 22)
        for row in short:
            a = int(row["start"], 16)
            old = V["from_archive"](self.scope[a])
            full = self.frames[row["start"]]
            t = self.image.frame(a)
            with self.subTest(va=hex(a)):
                self.assertEqual(bytes.fromhex(old["section"]) + b"\x00", t["lsda"])
                self.assertTrue(V["check_prefix"](old, full))
                self.assertEqual(t["filters"], {1: (-1,)})
                with self.assertRaises(ValueError):
                    V["compare_frame"](old, t)
                with self.assertRaises(ValueError):
                    V["compare_frame"](dict(full, section=old["section"] + "0100"), t)
                with self.assertRaises(ValueError):
                    V["compare_frame"](dict(full, section=full["section"] + "0100"), t)

    def test_cfa_table_and_range_corruption(self):
        counts = [0, 0]
        for a, row in self.scope.items():
            r = self.frames.get(hex(a)) or V["from_archive"](row)
            f = self.image.frame(a)
            with self.assertRaisesRegex(ValueError, "FDE length"):
                V["compare_frame"](r, dict(f, range=f["range"]+1))
            with self.assertRaisesRegex(ValueError, "CIE or personality"):
                V["compare_frame"](r, dict(f, cie=f["cie"][:-1]))
            for j, field in enumerate(("cfa", "lsda")):
                data = f[field]
                if not data:
                    continue
                for k in range(1 + data[0] if j == 0 else 0, len(data)):
                    bad = data[:k] + bytes([data[k] ^ 1]) + data[k+1:]
                    with self.assertRaises(ValueError):
                        V["compare_frame"](r, dict(f, **{field: bad}))
                    counts[j] += 1
        self.assertEqual(counts, [10697, 2486])

    def test_same_pad_set_different_routes(self):
        a = 0x2CF04A0
        target = self.image.frame(a)
        frame = self.frames[hex(a)]
        for changed_index in (0, 1, 2, 3):
            sites = list(target["sites"])
            j = next(i for i, entry in enumerate(sites) if entry[2])
            changed = list(sites[j])
            if changed_index == 2:
                other = next(i for i, entry in enumerate(sites) if entry[2] and i != j)
                second = list(sites[other])
                second[2], changed[2] = changed[2], second[2]
                sites[other] = tuple(second)
            else:
                changed[changed_index] += 1
            sites[j] = tuple(changed)
            self.assertEqual({x[2] for x in sites}, {x[2] for x in target["sites"]})
            with self.assertRaisesRegex(ValueError, "call sites or filters"):
                V["compare_frame"](frame, dict(target, sites=sites))
        # Swap the two actual encoded landing pads as well. They both
        # occupy two bytes and remain instruction starts.
        data = bytes.fromhex(frame["section"])
        self.assertEqual((data.count(bytes.fromhex("ca05")), data.count(bytes.fromhex("df05"))), (1, 1))
        x, y = data.index(bytes.fromhex("ca05")), data.index(bytes.fromhex("df05"))
        wrong = data[:x] + data[y:y+2] + data[x+2:y] + data[x:x+2] + data[y+2:]
        self.assertEqual({s[2] for s in V["parse_section"](wrong)["sites"]},
                         {s[2] for s in target["sites"]})
        with self.assertRaisesRegex(ValueError, "full exception table"):
            V["compare_frame"](dict(frame, section=wrong.hex()), target)
        code = self.image.body(a, target["range"])
        md = V["capstone"].Cs(V["capstone"].CS_ARCH_X86, V["capstone"].CS_MODE_64)
        middle = next(i.address+1 for i in md.disasm(code, 0) if i.size > 1)
        with self.assertRaisesRegex(ValueError, "landing pad"):
            V["route_check"](code, [(0, len(code), middle, 0)])

    def test_recompile_two_types_of_table(self):
        (ROOT / "work").mkdir(exist_ok=True)
        for job in ("octet", "heartbeat-bindings"):
            with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
                folder = Path(tmp)
                O.build(job, folder)
                fresh = O.collect(self.image, job, folder)
            for va, function in fresh.items():
                self.assertEqual(self.frames[hex(va)], function)
                code = self.image.body(va, function["size"])
                bad = bytes([code[0] ^ 1]) + code[1:]
                with self.assertRaisesRegex(ValueError, "different code"):
                    V["text_binding"](function, bad)

    def test_pin_the_rust_source_and_preserve_pic_bindings(self):
        # Run in isolation because the earlier packet imports a local module named verify.
        program = """
from pathlib import Path
import runpy
m = runpy.run_path(str(Path('research/work-items/RE-008-node115-consensus-signature-limbs/replay_limbs.py')))
source = m['TYPES'].read_bytes()
code = m['comparison_types'](source)
assert len(code.encode()) == 14818
assert m['comparison_types'](source + b'\\n# census change only\\n') == code
for altered in (b'BINCODE_FORK_LIB_RS = ' + repr(code + ' ').encode(), source + b'\\nBINCODE_FORK_LIB_RS = ""\\n'):
    try:
        m['comparison_types'](altered)
    except ValueError:
        pass
    else:
        raise AssertionError('changed or ambiguous Rust input')
addresses = {v for c in m['CASES'] for v in c[1:3]} | {p for _, p in m['PANICS'].values()}
registry = m['load_registry'](addresses)
assert set(registry) == addresses
for _, _, scalar, *_ in m['CASES']:
    assert registry[scalar]['fields']
    assert registry[scalar]['source']['body_sha256'] == '3046a0b3d4751b6affd37c743a304f303fb4363f901721ebfb6c3cddd74edf74'
"""
        subprocess.run([sys.executable, "-B", "-c", program], cwd=ROOT, check=True)

    def test_manifests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3907-codec-unwind-replay/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'call-sites.tsv', 'compiler.jsonl', 'earlier.py', 'frames.tsv', 'inputs.sha256', 'offline.log', 'owners.py', 'scope.tsv', 'scope_rows.py', 'verify.py'])
        for folder in (HERE, LIMBS):
            for line in (folder / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split(None, 1)
                self.assertEqual(S.digest((folder / name).read_bytes()), digest)
