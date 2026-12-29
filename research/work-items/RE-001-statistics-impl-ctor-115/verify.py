"""Packet checker for RE-001-statistics-impl-ctor-115.

Run from the repository root:
    python3 research/work-items/RE-001-statistics-impl-ctor-115/verify.py

Checks, all against the digest-verified work binary:
1. binary SHA-256 matches provenance/artifacts.json;
2. MANIFEST.sha256 entries match the packet files;
3. the excerpts regenerate byte-identically;
4. sampled instructions match a fresh objdump run and the raw binary
   (fixed samples plus 3 seeded random gate spots);
5. frames.txt rows match a fresh objdump frames dump;
6. the caller census reproduces records.json (all 12 targets);
7. relocations.txt re-derives from .rela.dyn;
8. vtables.tsv re-derives from .rela.dyn and the typeinfo names;
9. the packet literals re-read from the binary;
10. the model test file passes under plain python3.
Prints ALL CHECKS PASSED or the first failure.
"""

import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXCERPTS = [
    ("ctor-6071a00.objdump.txt", "0x6071a00", "0x6071b60"),
    ("ctor-cleanup-6071952.objdump.txt", "0x6071952", "0x60719f2"),
    ("builder-60716d0.objdump.txt", "0x60716d0", "0x6071952"),
    ("shared_init.txt", "0x606b020", "0x606b07c"),
    ("bucket_count_init.txt", "0x606b080", "0x606b0a2"),
    ("locked_init.txt", "0x606b0c0", "0x606b10a"),
    ("allocator-60d5d50.objdump.txt", "0x60d5d50", "0x60d5db0"),
    ("free-60d5db0.objdump.txt", "0x60d5db0", "0x60d5db9"),
    ("destroyer-606fd30.objdump.txt", "0x606fd30", "0x606fd94"),
    ("noop-dtor-5d89570.objdump.txt", "0x5d89570", "0x5d89575"),
    ("mutex-init-60d50c0.objdump.txt", "0x60d50c0", "0x60d5157"),
    ("mutex-destroy-60d5170.objdump.txt", "0x60d5170", "0x60d5200"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x60716E2: "48c70700000000",  # movq $0x0,(%rdi): entry zeroes *out
    0x6071719: "894808",  # mov %ecx,0x8(%rax): exponent store
    0x6071763: "48895038",  # mov %rdx,0x38(%rax): bucket_count store
    0x607174B: "e800460600",  # call allocator 0x60d5d50
    0x60717FA: "4885ed",  # test %rbp,%rbp: dead-release test
    0x6071A32: "c6472003",  # movb $0x3,0x20(%rdi): level byte 3
    0x6071A4A: "488907",  # mov %rax,(%rdi): StatisticsImpl vtable install
    0x606B096: "48898790030000",  # mov %rax,0x390(%rdi): bucket-count write
    0x606FD39: "48696ff840ce00",  # imul $0xce40,-0x8(%rdi),%rbp (7 bytes shown)
    0x5D89570: "f30f1efa",  # endbr64: no-op dtor entry
    0x60D5D78: "be40000000",  # mov $0x40,%esi: 64-byte alignment
    0x6071952: "4889ef",  # mov %rbp,%rdi: cleanup disposes the string
}

RELOC_SLOTS = [
    0x64D2B78,
    0x64D2B80, 0x64D2B88, 0x64D2B90, 0x64D2B98, 0x64D2BA0, 0x64D2BA8,
    0x64D2BB0, 0x64D2BB8, 0x64D2BC0, 0x64D2BC8, 0x64D2BD0, 0x64D2BD8,
    0x64D2BE0, 0x64D2BE8, 0x64D2BF0, 0x64D2BF8,
    0x64D2B60,
    0x64ED2B8,
    0x64D2D80,
    0x64D2D00,
]


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_CALLERS_TSV_EXACT = ['site\ttarget\tkind\tcontaining_fde', '0x606b09d\t0x606b020\ttail\t0x606b080..0x606b0a2', '0x606b0e4\t0x606b020\tcall\t0x606b0c0..0x606b10a', '0x5ef37d8\t0x606b080\tcall\t0x5ef3540..0x5ef3abe', '0x5ef3834\t0x606b080\tcall\t0x5ef3540..0x5ef3abe', '0x605ff51\t0x606b080\tcall\t0x605feb0..0x6060199', '0x607053b\t0x606b080\tcall\t0x6070500..0x60705d8', '0x60717a7\t0x606b080\tcall\t0x60716d0..0x6071952', '0x6190dc7\t0x606b080\tcall\t0x618fec0..0x6191bd6', '0x61a13f0\t0x606b080\tcall\t0x61a0dc0..0x61a3c78', '0x5d893bd\t0x606b0c0\tcall\t0x5d891b0..0x5d89564', '0x5ef37fd\t0x606b0c0\tcall\t0x5ef3540..0x5ef3abe', '0x5ef3859\t0x606b0c0\tcall\t0x5ef3540..0x5ef3abe', '0x605ff79\t0x606b0c0\tcall\t0x605feb0..0x6060199', '0x6070560\t0x606b0c0\tcall\t0x6070500..0x60705d8', '0x60717cc\t0x606b0c0\tcall\t0x60716d0..0x6071952', '0x6190dec\t0x606b0c0\tcall\t0x618fec0..0x6191bd6', '0x61a1419\t0x606b0c0\tcall\t0x61a0dc0..0x61a3c78', '0x6071904\t0x606fd30\tcall\t0x60716d0..0x6071952', '0x60719b9\t0x606fd30\tcall\t0x6071952..0x60719f2', '0x6071a85\t0x60716d0\tcall\t0x6071a00..0x6071b60', '0x6071b37\t0x6071952\ttail\t0x6071a00..0x6071b60', '0x6071bda\t0x6071a00\tcall\t0x6071ba0..0x6071ccb', '0x6077b74\t0x6071a00\tcall\t0x6077820..0x60780a0', '0x5d3e418\t0x60d50c0\tcall\t0x5d3e3a0..0x5d3e46d', '0x5d3f5c9\t0x60d50c0\tcall\t0x5d3f550..0x5d3f5e1', '0x5d856d9\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d85737\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d859f2\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d85a1f\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d86789\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d869c2\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5d873fb\t0x60d50c0\tcall\t0x5d85480..0x5d878e2', '0x5daf925\t0x60d50c0\tcall\t0x5daf810..0x5dafa01', '0x5f203d3\t0x60d50c0\tcall\t0x5f20380..0x5f204d6', '0x5f2318c\t0x60d50c0\tcall\t0x5f23140..0x5f23658', '0x5f3d8bd\t0x60d50c0\tcall\t0x5f3d790..0x5f3dbb1', '0x5fca738\t0x60d50c0\tcall\t0x5fca620..0x5fca774', '0x5fd159e\t0x60d50c0\tcall\t0x5fd0de0..0x5fd176a', '0x5feb333\t0x60d50c0\tcall\t0x5fea950..0x5feb71d', '0x6006a86\t0x60d50c0\tcall\t0x60063f0..0x6006fce', '0x6027ecc\t0x60d50c0\tcall\t0x6027e50..0x6028018', '0x6028aaa\t0x60d50c0\tcall\t0x6028a60..0x6028ba4', '0x602c49c\t0x60d50c0\tcall\t0x602c3a0..0x602c733', '0x60323fd\t0x60d50c0\tcall\t0x60323c0..0x60325c1', '0x6032531\t0x60d50c0\tcall\t0x60323c0..0x60325c1', '0x604b350\t0x60d50c0\tcall\t0x604b290..0x604b4ee', '0x605a71a\t0x60d50c0\tcall\t0x605a210..0x605ae90', '0x6071a7c\t0x60d50c0\tcall\t0x6071a00..0x6071b60', '0x60db99f\t0x60d50c0\tcall\t0x60db710..0x60dbd69', '0x61bbdc6\t0x60d50c0\tcall\t0x61bbdb0..0x61bbde2', '0x61bcd86\t0x60d50c0\tcall\t0x61bcd60..0x61bcda6', '0x61c4d6a\t0x60d50c0\tcall\t0x61c4d20..0x61c4fba', '0x61d2b46\t0x60d50c0\tcall\t0x61d2a90..0x61d2be3', '0x5d3b6bf\t0x60d5170\tcall\t0x5d3b6b0..0x5d3b6d1', '0x5d3c8fa\t0x60d5170\tcall\t0x5d3c8a0..0x5d3caaa', '0x5d3cb06\t0x60d5170\tcall\t0x5d3cab0..0x5d3ccba', '0x5d3cd16\t0x60d5170\tcall\t0x5d3ccc0..0x5d3ce95', '0x5d3cef6\t0x60d5170\tcall\t0x5d3cea0..0x5d3d0aa', '0x5d3d12d\t0x60d5170\tcall\t0x5d3d0aa..0x5d3d166', '0x5d3dd66\t0x60d5170\tcall\t0x5d3dd10..0x5d3dee5', '0x5d3e387\t0x60d5170\tcall\t0x5d3e384..0x5d3e39c', '0x5d487d5\t0x60d5170\ttail\t0x5d487b0..0x5d487da', '0x5d48804\t0x60d5170\tcall\t0x5d487e0..0x5d48817', '0x5d4cefd\t0x60d5170\tcall\t0x5d4ced0..0x5d4cf46', '0x5d4cf7d\t0x60d5170\tcall\t0x5d4cf50..0x5d4cfce', '0x5d5b3c5\t0x60d5170\tcall\t0x5d5b3a0..0x5d5b4b7', '0x5d84821\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d84960\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d84ba3\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d84baf\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d84c23\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d84c3b\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d8501b\t0x60d5170\tcall\t0x5d8479c..0x5d85475', '0x5d879fb\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d87aff\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d87dc7\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d87dfe\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d87f2b\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d87f37\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d88004\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d8801c\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d881ff\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d88290\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d8850f\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d88546\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d88673\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d8867f\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d886e8\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d88700\t0x60d5170\tcall\t0x5d878f0..0x5d887b0', '0x5d8987e\t0x60d5170\tcall\t0x5d89840..0x5d898b0', '0x5d89fae\t0x60d5170\tcall\t0x5d89f70..0x5d89fec', '0x5d8f5c6\t0x60d5170\tcall\t0x5d8f570..0x5d8f60f', '0x5d902de\t0x60d5170\tcall\t0x5d8fef0..0x5d906df', '0x5d960a6\t0x60d5170\tcall\t0x5d954b0..0x5d96890', '0x5f20367\t0x60d5170\tcall\t0x5f20364..0x5f2037c', '0x5f20815\t0x60d5170\ttail\t0x5f206a0..0x5f2089b', '0x5f3dc6e\t0x60d5170\tcall\t0x5f3dbc0..0x5f3dd0b', '0x5fca607\t0x60d5170\tcall\t0x5fca604..0x5fca61d', '0x5fcf6bc\t0x60d5170\tcall\t0x5fcf660..0x5fcf88c', '0x5fcfbd4\t0x60d5170\tcall\t0x5fcfb90..0x5fcfddf', '0x5fcfe24\t0x60d5170\tcall\t0x5fcfde0..0x5fd003f', '0x6026ec2\t0x60d5170\tcall\t0x6026e60..0x6026ef4', '0x6026f62\t0x60d5170\tcall\t0x6026f00..0x6026f94', '0x6027002\t0x60d5170\tcall\t0x6026fa0..0x6027034', '0x60270a2\t0x60d5170\tcall\t0x6027040..0x60270d4', '0x6027152\t0x60d5170\tcall\t0x60270e0..0x6027180', '0x60271f2\t0x60d5170\tcall\t0x6027180..0x6027220', '0x6027292\t0x60d5170\tcall\t0x6027220..0x60272c0', '0x6027332\t0x60d5170\tcall\t0x60272c0..0x6027360', '0x6027fdc\t0x60d5170\tcall\t0x6027e50..0x6028018', '0x6028a33\t0x60d5170\tcall\t0x6028a0e..0x6028a5d', '0x6028c37\t0x60d5170\tcall\t0x6028bb0..0x6028cea', '0x6028cd5\t0x60d5170\tcall\t0x6028bb0..0x6028cea', '0x602b042\t0x60d5170\tcall\t0x602afb0..0x602b07b', '0x602c332\t0x60d5170\tcall\t0x602c326..0x602c394', '0x602f219\t0x60d5170\tcall\t0x602f170..0x602f52b', '0x602f45a\t0x60d5170\ttail\t0x602f170..0x602f52b', '0x6032306\t0x60d5170\tcall\t0x60322f6..0x60323b1', '0x6032327\t0x60d5170\tcall\t0x60322f6..0x60323b1', '0x604a636\t0x60d5170\tcall\t0x604a4a0..0x604a826', '0x604b257\t0x60d5170\tcall\t0x604b240..0x604b28e', '0x60576fe\t0x60d5170\tcall\t0x60576b0..0x6057cf1', '0x605a103\t0x60d5170\tcall\t0x605a0f0..0x605a210', '0x6070f35\t0x60d5170\tcall\t0x6070ea0..0x607103c', '0x6071969\t0x60d5170\tcall\t0x6071952..0x60719f2', '0x60b2294\t0x60d5170\tcall\t0x60b2270..0x60b25df', '0x60b2604\t0x60d5170\tcall\t0x60b25e0..0x60b294f', '0x60b2990\t0x60d5170\tcall\t0x60b2950..0x60b2cf0', '0x60db5fa\t0x60d5170\tcall\t0x60db5cc..0x60db70d', '0x61bbf92\t0x60d5170\ttail\t0x61bbf80..0x61bbf97', '0x61bcf92\t0x60d5170\ttail\t0x61bcf80..0x61bcf97', '0x61c4c90\t0x60d5170\tcall\t0x61c4c56..0x61c4d18', '0x61c5a8c\t0x60d5170\ttail\t0x61c5700..0x61c5ac7', '0x5d3d259\t0x60d5d50\tcall\t0x5d3d170..0x5d3d4c5', '0x5daf8e7\t0x60d5d50\tcall\t0x5daf810..0x5dafa01', '0x5f3d87b\t0x60d5d50\tcall\t0x5f3d790..0x5f3dbb1', '0x607174b\t0x60d5d50\tcall\t0x60716d0..0x6071952', '0x5d3c8e2\t0x60d5db0\tcall\t0x5d3c8a0..0x5d3caaa', '0x5d3caee\t0x60d5db0\tcall\t0x5d3cab0..0x5d3ccba', '0x5d3ccfe\t0x60d5db0\tcall\t0x5d3ccc0..0x5d3ce95', '0x5d3cede\t0x60d5db0\tcall\t0x5d3cea0..0x5d3d0aa', '0x5d3dd4e\t0x60d5db0\tcall\t0x5d3dd10..0x5d3dee5', '0x5d8988d\t0x60d5db0\tcall\t0x5d89840..0x5d898b0', '0x5d89fbd\t0x60d5db0\tcall\t0x5d89f70..0x5d89fec', '0x5d8f5d5\t0x60d5db0\tcall\t0x5d8f570..0x5d8f60f', '0x5d902ef\t0x60d5db0\tcall\t0x5d8fef0..0x5d906df', '0x5d960ba\t0x60d5db0\tcall\t0x5d954b0..0x5d96890', '0x5f3dc7d\t0x60d5db0\tcall\t0x5f3dbc0..0x5f3dd0b', '0x606fd8e\t0x60d5db0\ttail\t0x606fd30..0x606fd94', '0x6070f2c\t0x60d5db0\tcall\t0x6070ea0..0x607103c', '0x6071868\t0x60d5db0\tcall\t0x60716d0..0x6071952', '0x60718f3\t0x60d5db0\tcall\t0x60716d0..0x6071952']

def callers_tsv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_TSV_EXACT else 'callers.tsv'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if callers_tsv_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
    data = open(os.path.join(ROOT, BIN), "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance/artifacts.json")))
    paths = [f for f in prov["files"] if f["path"] == "artifacts/node/115/hl-node"]
    if not paths or paths[0]["sha256"] != DIGEST:
        fail("provenance digest mismatch")
    records = json.load(open(os.path.join(HERE, "records.json")))
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    # MANIFEST
    manifest = {}
    for line in open(os.path.join(HERE, "MANIFEST.sha256")):
        parts = line.split()
        if len(parts) == 2:
            manifest[parts[1]] = parts[0]
    for name, want in manifest.items():
        got = hashlib.sha256(open(os.path.join(HERE, name), "rb").read()).hexdigest()
        if got != want:
            fail("manifest mismatch for %s" % name)
    # Excerpt regeneration
    fresh = {}
    for name, start, stop in EXCERPTS:
        out = subprocess.run(
            ["objdump", "-d",
             "--start-address=" + start, "--stop-address=" + stop, BIN],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        fresh[name] = out
        saved = open(os.path.join(HERE, name)).read()
        if out != saved:
            fail("excerpt does not regenerate: %s" % name)
    # Sampled instructions byte-for-byte vs fresh objdump and raw binary
    out = "".join(fresh.values())
    for va, want in SAMPLES.items():
        m = re.search(r"^\s*%x:\t([0-9a-f ]+)\t" % va, out, re.M)
        if not m:
            fail("sample %s missing from fresh objdump" % hex(va))
        if m.group(1).replace(" ", "") != want:
            fail("sample %s objdump mismatch" % hex(va))
        off = va - 0x1000  # .text file offset = VA - 0x1000
        if data[off:off + len(bytes.fromhex(want))].hex() != want:
            fail("sample %s raw binary mismatch" % hex(va))
    # Seeded random gate spots: 3 instructions picked from the excerpts
    candidates = []
    for name, _, _ in EXCERPTS:
        for line in open(os.path.join(HERE, name)):
            m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t\S", line)
            if m:
                candidates.append((int(m.group(1), 16),
                                   m.group(2).replace(" ", "")))
    random.seed(20261106)
    for va, want in random.sample(candidates, 3):
        m = re.search(r"^\s*%x:\t([0-9a-f ]+)\t" % va, out, re.M)
        if not m or m.group(1).replace(" ", "") != want:
            fail("random gate spot %s objdump mismatch" % hex(va))
        off = va - 0x1000
        if data[off:off + len(bytes.fromhex(want))].hex() != want:
            fail("random gate spot %s raw binary mismatch" % hex(va))
        print("gate spot OK: 0x%x (%s)" % (va, want))
    # Frames rows vs fresh objdump frames dump
    frames = subprocess.run(
        ["objdump", "--dwarf=frames", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    saved = [ln for ln in open(os.path.join(HERE, "frames.txt")).read().splitlines() if ln]
    for row in saved:
        if row not in frames:
            fail("frames row missing from fresh objdump: %s" % row)
    # Census reproduces records.json
    census = subprocess.run(
        [sys.executable, os.path.join(HERE, "census.py"), BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    blocks = {}
    current = None
    for line in census.splitlines():
        m = re.match(r"target (0x[0-9a-f]+)", line)
        if m:
            current = m.group(1)
            blocks[current] = {}
            continue
        m = re.match(r"  direct calls: (.*)", line)
        if m and current:
            blocks[current]["direct_calls"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  tail jumps: (.*)", line)
        if m and current:
            blocks[current]["tail_jumps"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  qword hits \(file offsets\): (.*)", line)
        if m and current:
            blocks[current]["qword_hits_file_offsets"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  RELATIVE slots: (.*)", line)
        if m and current:
            blocks[current]["relative_slots"] = [] if m.group(1) == "(none)" else m.group(1).split()
    cen = records["census"]
    if set(blocks) != set(cen):
        fail("census target set mismatch")
    for target, want in cen.items():
        got = blocks[target]
        if any(got[k] != want[k] for k in
               ("direct_calls", "tail_jumps",
                "qword_hits_file_offsets", "relative_slots")):
            fail("census mismatch for %s" % target)
    # Relocations re-derive from .rela.dyn
    RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
    relocs = {}
    for k in range(RELA_SIZE // 24):
        ro, info, add = struct.unpack_from("<QQq", data, RELA_OFF + k * 24)
        if ro in RELOC_SLOTS and (info & 0xFFFFFFFF) == 8:
            relocs[ro] = add
    saved_relocs = {}
    for line in open(os.path.join(HERE, "relocations.txt")):
        parts = line.split()
        if len(parts) == 3:
            saved_relocs[int(parts[0], 16)] = int(parts[2], 16)
    if saved_relocs != relocs:
        fail("relocations mismatch: %r vs %r" % (saved_relocs, relocs))
    # Vtables re-derive
    def cstr(va):
        end = data.find(b"\x00", va)
        return data[va:end].decode()
    if cstr(relocs[0x64D2B60]) != records["record_vtable"]["typeinfo_name"]:
        fail("HistogramImpl typeinfo name mismatch")
    if cstr(relocs[0x64D2D00]) != records["statisticsimpl_vtable"]["typeinfo_name"]:
        fail("StatisticsImpl typeinfo name mismatch")
    saved_vt = {}
    for line in open(os.path.join(HERE, "vtables.tsv")):
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 5 and parts[0].startswith("0x"):
            saved_vt[(parts[0], parts[1])] = parts[3]
    for off in range(0x00, 0x80, 0x08):
        slot = 0x64D2B80 + off
        key = ("0x64d2b80", "0x%02x" % off)
        if saved_vt.get(key) != "0x%x" % relocs[slot]:
            fail("vtable slot %s mismatch" % key[1])
    # Literals re-read
    if data[0x4539E0:0x4539F0] != b"StatisticsOption":
        fail("literal at 0x4539e0 mismatch")
    if data[0x97877C] != 0:
        fail("type byte at 0x97877c mismatch")
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_statistics_impl_ctor_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
