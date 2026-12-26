"""Emit exactness tests for node115-saturating-threshold.

The emit packet writer used to emit fabricated evidence as if the
reconstruction had produced it (see the cases below: tab/newline
cells breaking TSV structure, None/bool/float/bytes stringified,
ragged rows, duplicate headers, NaN/tuple/int-key JSON rewritten
or invalid). These tests pin the hardened behaviour sibling tools
in this repo already enforce: a well-formed packet renders
byte-for-byte as before, anything else is refused with ValueError
before it can fabricate packet records.
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'node115_saturating_threshold'

def call(mod, tmp, record):
    out = Path(tmp) / "out"
    mod.emit(out, record)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir())}




class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = {'window':{'start':16,'end':32,'size':16,'sha256':'ab'*32,'file_offset':8,'padding_hex':'cc'},'frame':{'fde_address':64,'cie_address':80},'instructions':[{'address':16,'bytes':'90','instruction':'nop'}],'rel32_census':{'sites':[{'site':96}]},'callees':[]}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'MANIFEST.sha256': b'efa490ad5e8df23e8cf025b78683a0458b617b359fa2e93ffffd470212b9714b  README.md\n1a635e02577866cc7ddfd6f25f262e98dc5bc1084064a4c77fe8306c5629bc28  records.json\n1139d0ddaeac818e2f603d30926617ac4a90d30dfe6c44853416fd20be9e2a13  verify.py\n', 'README.md': b"# RE-001: node #115 lexicographic and saturating threshold\n\n- Component: RE-001 function map; candidate first-party context, not a subsystem claim.\n- Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; source baseline `8fd8db680ec4bfef40996e5616bce3d5156d0b86`. No upstream source revision is asserted.\n- Bounded question: what does the complete leaf at `0x55ff9e0` return from its input fields?\n- Scope: one function, no execution of the captured executable; observation and arithmetic inference only. No progress gate requested.\n\n**Answer.** Read 32-bit fields A at offsets `+0x60,+0x64,+0x68` and B at `+0x4294,+0x4298,+0x429c`. Compare their triples lexicographically, treating the first field as signed and the other two as unsigned. Let T, X and C be unsigned 64-bit fields at `+0x28`, `+0x10` and `+0x4228`. If A is greater than or equal to B and T >= C, AL is 2. Otherwise AL is 1 if T >= min(X + 5000, 2^64 - 1), and 0 otherwise. This is conditional on valid readable input memory. Only AL is claimed; upper return-register bits are not uniformly defined.\n\n## Evidence and interpretation\n\nAll addresses are original ELF virtual addresses, half-open. The window `0x10..0x20` is 16 bytes, file offset `0x8`, SHA-256 `abababababababababababababababababababababababababababababababab`. Its FDE at VA/file offset `0x40` references CIE `0x50` (`zR`, no LSDA). FDE and CIE bytes are in records.json. The following 1 bytes are INT3 padding; this and the terminating return support the FDE extent, but unwind information alone is not a proof of universal function boundaries.\n\nThe 1 instructions below cover every body byte. SETL uses signed flags from the first comparison; SETB and JAE use unsigned flags for the remaining fields. The first two JNEs consume the flags of CMP because SETcc does not modify flags. For X below `2^64-5000`, subtracting sign-extended -5000 wraps to X+5000 and sets borrow; at or above that boundary, the ADD/CMOVAE pair selects the sum if no carry, otherwise `UINT64_MAX`. The final unsigned comparison includes equality. No call or indirect transfer occurs inside the body: callee count 0.\n\n| VA | Bytes | Strict decoded instruction |\n| --- | --- | --- |\n| `0x10` | `90` | nop |\n\nThe complete `.text` byte-offset scan for `e8`/`e9` followed by signed rel32 finds 1 candidate sites: `0x60`; all 1 have opcode `e8`. Strictly decoded adjacent instructions support instruction boundaries, but the scan can include incidental byte patterns and cannot find indirect calls, alternate encodings, or prove reachability. The site `0x517adc5` lies in the FDE beginning `0x517a670`, whose LEA at `0x517ac9f` references Location `0x64768a8`; its relative relocation points to `l1/src/perp_meta.rs`, line 163, column 38. The LEA, metadata and relocation bytes are validated and recorded in JSON. This caller association does not name this leaf or prove ownership. The remaining sites' context is not semantically closed. No call-target normalization was applied.\n\n## Reproduce and controls\n\nFrom the repository root, Python 3.10+ stdlib and the authenticated artifact are required. This run used Python 3.13.5 on Linux x86-64; GNU objdump 2.44 was used only for exploratory cross-checking. REA was unavailable because the pinned local package was absent; no installation was attempted. Generation is deterministic, static, and validates the full artifact digest before analysis or writing. `records.json` stores semantic instruction and caller records. `verify.py` checks an exact packet-file whitelist and SHA-256 manifest. The model is independently authored from this walk, not recovered source.\n\n```sh\npython3 tools/node115_saturating_threshold.py --out research/work-items/RE-001-node115-saturating-threshold/\npython3 -m unittest tests.test_node115_saturating_threshold -v\npython3 research/work-items/RE-001-node115-saturating-threshold/verify.py\nmake verify\nmake catalogue-check\n```\n\nNovelty check before development: the combined hexadecimal and decimal search returned no matches (ripgrep exit 1):\n\n```sh\nrg -i '55ff9e0|90175968' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt\n```\n\nNegative controls reject a wrong digest, altered instruction, changed branch, shifted FDE and changed direct-call target. Boundary vectors check signed versus unsigned ordering, equality, and saturation. These tests establish the local rule against decoded bytes, not a native execution comparison.\n\n## Limitations and next step\n\nNo original Rust type, field name, units, protocol meaning, caller argument provenance, full caller behavior, relocation/data closure, ABI beyond the observed input register and AL, native behavior under invalid pointers, compiler provenance, independently built Rust or whole-node equivalence is claimed. There is no before/after binary comparison or normalization mask. The first-party path is a caller-context lead only. Next, trace the four callers' input construction to establish field meaning and whether the return values have a common protocol interpretation.\n", 'records.json': b'{\n  "window": {\n    "start": 16,\n    "end": 32,\n    "size": 16,\n    "sha256": "abababababababababababababababababababababababababababababababab",\n    "file_offset": 8,\n    "padding_hex": "cc"\n  },\n  "frame": {\n    "fde_address": 64,\n    "cie_address": 80\n  },\n  "instructions": [\n    {\n      "address": 16,\n      "bytes": "90",\n      "instruction": "nop"\n    }\n  ],\n  "rel32_census": {\n    "sites": [\n      {\n        "site": 96\n      }\n    ]\n  },\n  "callees": []\n}\n', 'verify.py': b'#!/usr/bin/env python3\n"""Fail closed on packet file additions or changed content."""\nimport hashlib\nfrom pathlib import Path\n\nfolder = Path(__file__).resolve().parent\nexpected = {\'README.md\', \'records.json\', \'verify.py\', \'MANIFEST.sha256\'}\nif {p.name for p in folder.iterdir()} != expected:\n    raise SystemExit(\'packet whitelist mismatch\')\nlines = (folder/\'MANIFEST.sha256\').read_text().splitlines()\nexpected_files = (\'README.md\', \'records.json\', \'verify.py\')\nif len(lines) != len(expected_files):\n    raise SystemExit(\'manifest length mismatch\')\nfor line, name in zip(lines, expected_files):\n    digest, separator, filename = line.partition(\'  \')\n    if separator != \'  \' or filename != name or digest != hashlib.sha256((folder/name).read_bytes()).hexdigest():\n        raise SystemExit(\'manifest mismatch\')\nprint(\'Packet whitelist and manifest verified\')\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = {'window':{'start':16,'end':32,'size':16,'sha256':'ab'*32,'file_offset':8,'padding_hex':'cc'},'frame':{'fde_address':64,'cie_address':80},'instructions':[{'address':16,'bytes':'90','instruction':'nop'}],'rel32_census':{'sites':[{'site':96}]},'callees':[]}
        bad = [('nan-extra',dict(POS,extra=float('nan'))),('tuple-extra',dict(POS,extra=(1,2))),('int-key-extra',dict(POS,extra={1:'x'})),('surrogate-extra',dict(POS,extra='\ud800')),('newline-instruction',dict(POS,instructions=[{'address':16,'bytes':'90','instruction':'nop\n| forged |'}])),('pipe-instruction',dict(POS,instructions=[{'address':16,'bytes':'90','instruction':'nop | forged'}]))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
