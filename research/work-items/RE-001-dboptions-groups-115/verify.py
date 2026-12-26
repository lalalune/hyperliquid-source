#!/usr/bin/env python3
"""Self-checks for RE-001-dboptions-groups-115.

Checks: artifact digest vs provenance/artifacts.json, MANIFEST.sha256,
excerpt regeneration byte-for-byte vs fresh objdump, FDE ranges,
raw-binary spot bytes for cited instructions, RegisterOptions caller
census reproduction (37 sites, matching #3257), literals, semantic-only
records, and the model tests.

Run from the repo root:
    python3 research/work-items/RE-001-dboptions-groups-115/verify.py
"""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
VA_TO_OFF = 0x1000  # .text vaddr - file offset

FUNCS = {
    "fn-60a47f0-dboptions-configurable-ctor.objdump.txt": (0x60A47F0, 0x60A636B),
    "fn-6099ce0-register-options.objdump.txt": (0x6099CE0, 0x6099E34),
}

SPOTS = {
    0x60A47F0: bytes.fromhex("f30f1efa"),        # host endbr64
    0x60A486E: bytes.fromhex("48c7430800000000"),  # vector begin = 0
    0x60A4895: bytes.fromhex("48c7431000000000"),  # vector end = 0
    0x60A48A6: bytes.fromhex("48c7431800000000"),  # vector capacity = 0
    0x60A48AE: bytes.fromhex("488903"),           # first vtable store
    0x60A48F1: bytes.fromhex("660f6f05e7f83afa"),  # movdqa "MutableDBOptions"
    0x60A4901: bytes.fromhex("488d0db8244600"),   # lea mutable map 0x6506dc0
    0x60A492A: bytes.fromhex("e8b153ffff"),       # call RegisterOptions #1
    0x60A4958: bytes.fromhex("488903"),           # second vtable store
    0x60A50AA: bytes.fromhex("660f6f05eeb93afa"),  # movdqa "ImmutableDBOptio"
    0x60A50BA: bytes.fromhex("488d0dbf1c4600"),   # lea dboptions map 0x6506d80
    0x60A50C9: bytes.fromhex("ba6e730000"),       # mov $0x736e ("ns")
    0x60A50F2: bytes.fromhex("e8e94bffff"),       # call RegisterOptions #2
    0x6099CE0: bytes.fromhex("f30f1efa"),         # helper endbr64
    0x6099D7F: bytes.fromhex("660f6f442430"),     # movdqa base/map store
    0x6099D89: bytes.fromhex("4883431030"),       # end += 0x30
    0x6099E0A: bytes.fromhex("e881f9ffff"),       # call growth 0x6099790
}

FDEs = {
    0x60A47F0: 0x60A636B,
    0x6099CE0: 0x6099E34,
    0x6099790: 0x6099CAD,
}

CALLERS = {
    0x6099CE0: 37,  # direct E8 call sites; must match #3257 exactly
}

LITERALS = {
    0x4541E0: b"MutableDBOptions",
    0x450AA0: b"ImmutableDBOptio",
}

failures = []


EXPECTED_FRAMES_EXACT = ['function\tfde_start\tfde_end', '0x60a47f0\t0x60a47f0\t0x60a636b', '0x6099ce0\t0x6099ce0\t0x6099e34', '0x6099790\t0x6099790\t0x6099cad']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_CALLERS_EXACT = ['site\ttarget\tenclosing_fde\tnote', '0x5fd0124\t0x6099ce0\t0x5fd0090..0x5fd0178\tempty-key group (#3257)', '0x5fd73cb\t0x6099ce0\t0x5fd7360..0x5fd7466\tnot individually analysed', '0x5fd73f1\t0x6099ce0\t0x5fd7360..0x5fd7466\tnot individually analysed', '0x5fd7417\t0x6099ce0\t0x5fd7360..0x5fd7466\tnot individually analysed', '0x5fe7292\t0x6099ce0\t0x5fe7210..0x5fe72e8\tnot individually analysed', '0x5feeb6a\t0x6099ce0\t0x5feeab0..0x5feec0d\tnot individually analysed', '0x5ff677e\t0x6099ce0\t0x5ff6690..0x5ff682e\tnot individually analysed', '0x5ff6926\t0x6099ce0\t0x5ff6880..0x5ff6978\tnot individually analysed', '0x5ff6af6\t0x6099ce0\t0x5ff6a00..0x5ff6c70\tnot individually analysed', '0x5ff6e51\t0x6099ce0\t0x5ff6d60..0x5ff70a7\tnot individually analysed', '0x5ff7279\t0x6099ce0\t0x5ff7120..0x5ff7419\tnot individually analysed', '0x5ff7377\t0x6099ce0\t0x5ff7120..0x5ff7419\tnot individually analysed', '0x5ffacee\t0x6099ce0\t0x5ffabd0..0x5ffae04\tnot individually analysed', '0x6028b3a\t0x6099ce0\t0x6028a60..0x6028ba4\tnot individually analysed', '0x6029454\t0x6099ce0\t0x6029390..0x60294f5\tnot individually analysed', '0x6029494\t0x6099ce0\t0x6029390..0x60294f5\tnot individually analysed', '0x605f232\t0x6099ce0\t0x605f150..0x605f28e\tnot individually analysed', '0x6061fdf\t0x6099ce0\t0x6061f10..0x6062037\tnot individually analysed', '0x60644fc\t0x6099ce0\t0x6064440..0x6064551\tSkipListFactoryOptions group (#3257)', '0x606794c\t0x6099ce0\t0x6067890..0x60679a1\tnot individually analysed', '0x6071af1\t0x6099ce0\t0x6071a00..0x6071b60\tnot individually analysed', '0x608749a\t0x6099ce0\t0x6086e00..0x608818d\tnot individually analysed', '0x6087ce8\t0x6099ce0\t0x6086e00..0x608818d\tnot individually analysed', '0x60935c5\t0x6099ce0\t0x6093540..0x609360d\tnot individually analysed', '0x60a492a\t0x6099ce0\t0x60a47f0..0x60a636b\tMutableDBOptions group (this packet)', '0x60a50f2\t0x6099ce0\t0x60a47f0..0x60a636b\tImmutableDBOptions group (this packet)', '0x60db9db\t0x6099ce0\t0x60db710..0x60dbd69\tBlockTableOptions group (#3257)', '0x615b153\t0x6099ce0\t0x615b090..0x615b1a8\tnot individually analysed', '0x6193ac7\t0x6099ce0\t0x6193a00..0x6193b1c\tnot individually analysed', '0x61f7005\t0x6099ce0\t0x61f6f40..0x61f70a5\tnot individually analysed', '0x61f7795\t0x6099ce0\t0x61f76d0..0x61f7835\tnot individually analysed', '0x61fb14b\t0x6099ce0\t0x61fb0d0..0x61fb193\tnot individually analysed', '0x6202aa4\t0x6099ce0\t0x6202a10..0x6202b50\tnot individually analysed', '0x6202afc\t0x6099ce0\t0x6202a10..0x6202b50\tnot individually analysed', '0x620561a\t0x6099ce0\t0x6205560..0x620566b\tnot individually analysed', '0x6205847\t0x6099ce0\t0x6205790..0x62058f7\tnot individually analysed', '0x6205895\t0x6099ce0\t0x6205790..0x62058f7\tnot individually analysed']


def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'work_item': 'RE-001-dboptions-groups-115', 'question': 'What are the 0x30-byte option-group elements at object+0x08..+0x10 — their +0x00..+0x18 fields and C++ name — and which groups does the DBOptions configurable register?', 'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'host': {'address': '0x60a47f0', 'fde': '0x60a47f0..0x60a636b', 'cpp_name': 'rocksdb::DBOptionsConfigurable::DBOptionsConfigurable(const rocksdb::DBOptions&, const std::unordered_map<std::string, std::string>*)', 'cpp_name_source': 'docs/PROGRESS.md vendor census (librocksdb-sys 0.11.0+8.1.1)', 'role': 'Builds a Configurable adapter around a DBOptions plus an input string map; registers exactly two option groups, then constructs the ImmutableDBOptions subobject at +0x98.', 'vector_triple': {'begin': 'object+0x08', 'end': 'object+0x10', 'capacity_end': 'object+0x18', 'initial': 'all zero (0x60a486e, 0x60a4895, 0x60a48a6)', 'input_map_slot': "object+0x90 holds the ctor's third argument (0x60a484f)"}, 'vtable_change': {'first': '0x64d3638 stored at (%rbx) (0x60a48ae)', 'second': '0x64d36b8 stored at (%rbx) (0x60a4958)', 'note': 'The vtable pointer is overwritten between the two registrations; the reason is not pinned here.'}}, 'register_helper': {'address': '0x6099ce0', 'fde': '0x6099ce0..0x6099e34', 'cpp_name': 'rocksdb::Configurable::RegisterOptions(const std::string&, void*, const std::unordered_map<std::string, rocksdb::OptionTypeInfo>*)', 'cpp_name_source': 'docs/PROGRESS.md vendor census (librocksdb-sys 0.11.0+8.1.1)', 'signature': '(Configurable* object, const std::string* name, void* base, const unordered_map<string, OptionTypeInfo>* map)', 'element_layout': {'size_bytes': 48, 'name': 'element+0x00..+0x20 is a std::string: data pointer +0x00, size +0x08, SSO buffer +0x10..+0x20', 'base': 'element+0x20 is the options-base pointer', 'map': 'element+0x28 is the OptionTypeInfo map pointer'}, 'growth_helper': {'address': '0x6099790', 'fde': '0x6099790..0x6099cad', 'called_at': '0x6099e0a, only when end == capacity-end', 'capacity_rule': '1 for an empty vector, else min(2*size, MAX_SIZE); MAX_SIZE = (2**63 - 1) // 48 = 192153584101141162 (#3257)'}, 'fast_path': 'When spare capacity exists the record is written into the slot at end (SSO name copied inline, heap name via _M_create + memcpy, base and map by one movdqa at 0x6099d7f), then end advances by 0x30 (0x6099d89).'}, 'registrations': [{'index': 0, 'call_site': '0x60a492a', 'name': 'MutableDBOptions', 'name_chars': 16, 'name_storage': 'heap (16 > 15 SSO limit; _M_create + memcpy)', 'name_literal': '0x4541e0 (movdqa at 0x60a48f1)', 'base': 'object+0x20 (lea at 0x60a48e7)', 'map': '0x6506dc0', 'map_entries': 19, 'map_source': '#4237 (MutableDBOptions map, 19 entries)', 'arg_setup': 'rdi=object, rsi=stack string at 0x2f0(%rsp), rdx=object+0x20, rcx=0x6506dc0', 'growth': 'vector empty, end == capacity-end == 0, so the growth path runs; capacity becomes 1'}, {'index': 1, 'call_site': '0x60a50f2', 'name': 'ImmutableDBOptions', 'name_chars': 18, 'name_storage': 'heap (18 > 15 SSO limit; _M_create + memcpy)', 'name_literal': '0x450aa0 chunk "ImmutableDBOptio" (movdqa at 0x60a50aa) + immediate 0x736e "ns" at buffer+16 (mov at 0x60a50c9)', 'base': 'object+0x98 (lea at 0x60a495b, staged in (%rsp) at 0x60a4965, still live at the call)', 'map': '0x6506d80', 'map_entries': 81, 'map_source': '#4237 (DBOptions map, 81 entries)', 'arg_setup': 'rdi=object, rsi=stack string at 0x2f0(%rsp), rdx=object+0x98, rcx=0x6506d80', 'growth': 'after group 0, end == capacity-end again (capacity 1), so the growth path runs; capacity becomes 2'}], 'resulting_vector': {'size': 2, 'capacity': 2, 'elements': [{'name': 'MutableDBOptions', 'base': 'object+0x20', 'map': '0x6506dc0'}, {'name': 'ImmutableDBOptions', 'base': 'object+0x98', 'map': '0x6506d80'}]}, 'census': {'register_options_sites': 37, 'note': 'Every direct E8 call site of 0x6099ce0 (callers.tsv, with enclosing FDE). Matches #3257 exactly. Three sites were pinned by #3257 (BlockTableOptions, SkipListFactoryOptions, empty-key); the two sites in this packet are new; the remaining 32 are listed but not individually analysed.'}, 'readers_negative_evidence': {'note': "The map serializer 0x6097630 (#4337) and the apply loop 0x609c8c0 (#4334) walk the same vector but read only element+0x20 (base) and element+0x28 (map); neither reads the element name at +0x00..+0x18. Slot 12's rcx string comes from the literal 0x4376fd (#4328), not from an element. Which code reads the group name at runtime is an open unknown."}, 'resolves': ['#3257 open unknown, for these two sites: the keys and fields of the RegisterOptions call sites in DBOptionsConfigurable', "#4337 open unknown, for the DBOptions object: the 0x30-byte element's +0x00..+0x18 fields are a std::string name, and the element is a Configurable::RegisterOptions group record"], 'open_unknowns': ['The keys and fields of the other 32 RegisterOptions call sites (listed in callers.tsv, not individually analysed).', 'Which code reads the element name string (+0x00..+0x18) at runtime; the serializer and apply loop read only +0x20/+0x28.', 'Why DBOptionsConfigurable overwrites its vtable pointer (0x64d3638 -> 0x64d36b8) between the two registrations.', 'The internals of the adjacent ctor calls in 0x60a47f0 (0x60a43c0 at object+0x98, 0x5d38750 at object+0x2d8, 0x60a3b60); only their arg registers are recorded here.', 'The contents of the .bss maps at 0x6506dc0 / 0x6506d80 beyond their entry counts from #4237 (file-unbacked; only addresses are pinned).']}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail else ""))
    if not ok:
        failures.append(name)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def call_sites(data, target):
    seg = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    sites = set()
    i = 0
    while True:
        i = seg.find(b"\xe8", i)
        if i == -1 or i + 5 > len(seg):
            break
        rel = struct.unpack_from("<i", seg, i + 1)[0]
        site = TEXT_VA + i
        if site + 5 + rel == target:
            sites.add(site)
        i += 1
    return sites


def main() -> int:
    check('frames.txt exact', frames_exact_mismatch((HERE / 'frames.txt').read_text().splitlines()) is None)
    check('callers.tsv exact', callers_exact_mismatch((HERE / 'callers.tsv').read_text().splitlines()) is None)
    check('records.json exact', records_exact_mismatch(json.loads((HERE / 'records.json').read_text())) is None)
    data = BIN.read_bytes()

    # 1. artifact digest
    prov = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    want = next(f["sha256"] for f in prov["files"]
                if f["path"] == "artifacts/node/115/hl-node")
    check("artifact digest", sha256_file(BIN) == want, want[:16])

    # 2. manifest
    manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
    ok = True
    for line in manifest:
        digest, name = line.split(None, 1)
        if sha256_file(HERE / name) != digest:
            ok = False
            print(f"  manifest mismatch: {name}")
    check("MANIFEST.sha256", ok, f"{len(manifest)} files")

    # 3. excerpt regeneration
    ok = True
    for name, (start, stop) in FUNCS.items():
        out = subprocess.check_output(
            ["objdump", "-d", f"--start-address={start:#x}",
             f"--stop-address={stop:#x}", "artifacts/node/115/hl-node"],
            cwd=ROOT, text=True).replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
        if (HERE / name).read_text() != out:
            ok = False
            print(f"  excerpt mismatch: {name}")
    check("excerpts regenerate byte-for-byte", ok, f"{len(FUNCS)} files")

    # 4. FDE ranges
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import eh_frame_records
    _, frames = eh_frame_records(data)
    fde = {f["start"]: f["end"] for f in frames}
    ok = all(fde.get(s) == e for s, e in FDEs.items())
    check("FDE ranges", ok, f"{len(FDEs)} functions")

    # 5. raw-binary spot bytes
    ok = True
    for va, want in SPOTS.items():
        if data[va - VA_TO_OFF:va - VA_TO_OFF + len(want)] != want:
            ok = False
            print(f"  spot mismatch: {va:#x}")
    check("raw-binary spot bytes", ok, f"{len(SPOTS)} sites")

    # 6. caller census (count + exact site set vs callers.tsv)
    sites = call_sites(data, 0x6099CE0)
    tsv = (HERE / "callers.tsv").read_text().splitlines()[1:]
    tsv_sites = {int(row.split("\t")[0], 16) for row in tsv}
    check("caller census", sites == tsv_sites and len(sites) == 37,
          f"{len(sites)} sites")

    # 7. literals in .rodata (fixed-length slices: these are literal
    # chunks inside longer runs, not NUL-terminated strings)
    ok = True
    for va, want in LITERALS.items():
        if data[va:va + len(want)] != want:
            ok = False
            print(f"  literal mismatch: {va:#x}")
    check("literals", ok, f"{len(LITERALS)} strings")

    # 8. semantic-only records, full digest
    raw = (HERE / "records.json").read_text()
    rec = json.loads(raw)
    bad = [k for k in ('"mnemonic"', '"instructions"', '"opcodes"') if k in raw]
    check("records are semantic-only", not bad, f"bad keys: {bad}")
    check("records bound to full node #115 digest",
          rec.get("artifact_sha256", "") == DIGEST
          and len(rec.get("artifact_sha256", "")) == 64)

    # 9. model tests
    r = subprocess.run(
        [sys.executable, "-m", "pytest",
         "tests/test_dboptions_groups_115.py", "-q"],
        cwd=ROOT, capture_output=True, text=True)
    last = r.stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin").strip().splitlines()[-1] if r.stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin").strip() else ""
    check("model tests", r.returncode == 0, last)

    print(f"\n{len(failures)} failures" if failures else "\nALL CHECKS PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
