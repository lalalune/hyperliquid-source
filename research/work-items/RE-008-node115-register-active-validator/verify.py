"""Static verifier for RE-008 node #115 register_active_validator (0x4225b80..0x4225c74).

Reads the authenticated #115 ELF, checks the binary anchors recorded in README.md,
compiles candidate.rs with the census rustc 1.95.0 flags and reports the measured
divergence of each candidate. No captured binary is executed.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import difflib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4225B80, 0x4225C74
FLAGS = ["--edition=2021", "--crate-type=rlib", "--crate-name=re008_register_active_validator",
         "-C", "opt-level=3", "-C", "overflow-checks=yes", "--emit=obj"]
CANDIDATES = ["candidate_a_nested", "candidate_b_split_into_mut", "candidate_g_merged_into_mut",
              "candidate_x_result_map"]
MATCH = "candidate_x_result_map"
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
GOT_SLOT, GOT_TARGET = 0x64DF770, 0x1680BD0
RELOC_TARGETS = [
    ("L1Map$LT$K$C$V$GT$5entry", 0x3CCA750),
    ("btree_insert_entry", 0x37087B0),
    ("deque_insert", 0x454D470),
    (".rodata..Lanon.", 0x7C624D),
    (".data.rel.ro..Lanon.", 0x647DC88),
    ("option13expect_failed", GOT_SLOT),
]


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, "target digest mismatch"
    return data


def va_off(data, va):
    ph = struct.unpack_from("<Q", data, 0x20)[0]
    for i in range(struct.unpack_from("<H", data, 0x38)[0]):
        p = struct.unpack_from("<IIQQQQQQ", data, ph + i * 56)
        if p[0] == 1 and p[3] <= va < p[3] + p[5]:
            return va - p[3] + p[2]
    raise KeyError(hex(va))


def rel32(data, va):
    return va + 5 + struct.unpack_from("<i", data, va_off(data, va) + 1)[0]


def exec_rel32_callers(data, targets):
    """Scan every executable PT_LOAD for E8/E9 rel32 transfers to any of targets."""
    want = set(targets)
    hits = {t: [] for t in targets}
    ph = struct.unpack_from("<Q", data, 0x20)[0]
    for i in range(struct.unpack_from("<H", data, 0x38)[0]):
        p = struct.unpack_from("<IIQQQQQQ", data, ph + i * 56)
        if p[0] != 1 or not p[1] & 1:
            continue
        off, va, size = p[2], p[3], p[5]
        for op in (0xE8, 0xE9):
            j = data.find(bytes([op]), off, off + size - 4)
            while j != -1:
                src = va + (j - off)
                dst = src + 5 + struct.unpack_from("<i", data, j + 1)[0]
                if dst in want:
                    hits[dst].append(hex(src))
                j = data.find(bytes([op]), j + 1, off + size - 4)
    return {hex(t): sorted(v) for t, v in hits.items()}


def location_record(data, va):
    """Location = (file ptr via R_X86_64_RELATIVE, file len, line, col)."""
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    row = [l.split() for l in rela.splitlines() if l.lower().startswith("%016x" % va)]
    assert row and row[0][2] == "R_X86_64_RELATIVE", row
    ptr = int(row[0][-1], 16)
    length, line, col = struct.unpack_from("<QII", data, va_off(data, va) + 8)
    return {"file_ptr_relative": hex(ptr), "len": length, "line": line, "col": col,
            "file": data[va_off(data, ptr):va_off(data, ptr) + length].decode()}


def anchors(data):
    fdes = {r["start"]: r["end"] for r in fde_extents(data)[1]}
    body = data[va_off(data, START):va_off(data, END)]
    out = {
        "fde_extent": [hex(START), hex(fdes[START])],
        "calls": {hex(va): hex(rel32(data, va)) for va in (0x4225B98, 0x4225BF1, 0x4225C39, 0x3C3D911)},
        "callee_extents": {hex(a): hex(fdes[a]) for a in (0x3CCA750, 0x37087B0, 0x454D470)},
        "panic_message": data[va_off(data, 0x7C624D):va_off(data, 0x7C624D) + 20].decode(),
        "location_file": data[0x4402CD:0x4402CD + 24].decode(),
        "location_line_col": list(struct.unpack_from("<II", data, va_off(data, 0x647DC88) + 16)),
        "error_immediates": {"already_registered": body[0x1D:0x21].hex(), "ok_niche": body[0x7B:0x7F].hex()},
    }
    assert out["fde_extent"] == ["0x4225b80", "0x4225c74"]
    assert out["calls"] == {"0x4225b98": "0x3cca750", "0x4225bf1": "0x37087b0",
                            "0x4225c39": "0x454d470", "0x3c3d911": "0x4225b80"}
    assert out["panic_message"] == "Out of bounds access"
    assert out["location_file"] == "base/src/l1_map/entry.rs"
    out["location_record"] = location_record(data, 0x647DC88)
    assert out["location_record"] == {"file_ptr_relative": "0x4402cd", "len": 24, "line": 64, "col": 17,
                                       "file": "base/src/l1_map/entry.rs"}
    assert out["location_line_col"] == [64, 17]
    out["rel32_callers"] = exec_rel32_callers(data, (START, 0x3CCA750, 0x37087B0, 0x454D470))
    assert out["rel32_callers"] == {"0x4225b80": ["0x3c3d911"], "0x3cca750": ["0x4225b98"],
                                     "0x37087b0": ["0x4225bf1"], "0x454d470": ["0x4225c39"]}, out["rel32_callers"]
    assert out["error_immediates"] == {"already_registered": "66b89700", "ok_niche": "66b8a201"}
    return out, body


def compile_candidates(tmp):
    src = HERE / "candidate.rs"
    obj = Path(tmp) / "c.o"
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str(src), "-o", str(obj)], check=True, capture_output=True)
    heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
    res = {}
    for name in CANDIDATES:
        sec = next(l.split()[1] for l in heads.splitlines() if re.match(r"\s*\d+ ", l) and name in l.split()[1])
        binp = Path(tmp) / (name + ".bin")
        subprocess.run(["objcopy", "-O", "binary", "-j", sec, str(obj), str(binp)], check=True)
        code = binp.read_bytes()
        rels = subprocess.run(["objdump", "-r", "-j", sec, str(obj)], capture_output=True, text=True, check=True).stdout
        mask = set()
        rows = []
        for l in rels.splitlines():
            m = re.match(r"([0-9a-f]{16}) R_X86_64_(PC32|PLT32|GOTPCREL)\s+(\S+?)([-+]0x[0-9a-f]+)?$", l.strip())
            if m:
                off = int(m.group(1), 16)
                mask.update(range(off, off + 4))
                rows.append({"offset": off, "kind": KINDS[m.group(2)], "width": 4,
                             "addend": int(m.group(4) or "0", 16), "symbol": m.group(3)})
        res[name] = (code, sorted(mask), rows)
    return ver, res


def main():
    data = load()
    anc, body = anchors(data)
    with tempfile.TemporaryDirectory() as tmp:
        ver, res = compile_candidates(tmp)
    rows = []
    for name, (code, mask, _) in res.items():
        n = min(len(code), len(body))
        diffs = [i for i in range(n) if code[i] != body[i] and i not in mask]
        prefix = next((i for i in range(n) if code[i] != body[i] and i not in mask), n)
        rows.append({"candidate": name, "source_length": len(code), "target_length": len(body),
                     "extent_equal": len(code) == len(body), "aligned_nonreloc_diffs": len(diffs),
                     "equal_prefix_bytes": prefix, "source_sha256": hashlib.sha256(code).hexdigest(),
                     "alignment": align(code, set(mask), body, set(res[MATCH][1]))})
    qual = qualify(data, body, *res[MATCH])
    report = {"rustc": ver, "target_body_sha256": hashlib.sha256(body).hexdigest(), "anchors": anc, "candidates": rows,
              "byte_match": any(r["extent_equal"] and r["aligned_nonreloc_diffs"] == 0 for r in rows),
              "match": qual}
    assert report["byte_match"] and qual["relocations_resolved"] == len(qual["relocations"])
    code = res[MATCH][0]
    records = {
        "work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
        "build": ["rustc", "+1.95.0", *FLAGS, "research/work-items/" + HERE.name + "/candidate.rs"],
        "source_sha256": hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest(),
        "records": [{"start": START, "end": END, "file_offset": va_off(data, START), "source_offset": 0,
                     "symbol": MATCH, "source_body_sha256": hashlib.sha256(code).hexdigest(),
                     "target_body_sha256": hashlib.sha256(body).hexdigest(),
                     "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in qual["relocations"]],
                     "resolved_relocations": qual["relocations"]}],
    }
    if "--write" in sys.argv:
        (HERE / "source.hex").write_text(code.hex() + "\n")
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + "\n")
    assert (HERE / "source.hex").read_text().strip() == code.hex(), "source.hex is stale"
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204) == records, "records.json is stale"
    print(json.dumps(report, indent=1))
    return 0


def align(code, mask, body, tmask):
    """difflib alignment of candidate bytes against the target body, each with its own relocation fields zeroed."""
    a = bytes(0 if i in mask else b for i, b in enumerate(code))
    b = bytes(0 if i in tmask else x for i, x in enumerate(body))
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    ops = [[t, i1, i2, j1, j2] for t, i1, i2, j1, j2 in sm.get_opcodes() if t != "equal"]
    suffix = 0
    while suffix < min(len(a), len(b)) and a[-1 - suffix] == b[-1 - suffix]:
        suffix += 1
    return {"matched_bytes": sum(m.size for m in sm.get_matching_blocks()), "equal_suffix_bytes": suffix,
            "non_equal_opcodes": ops}


def qualify(data, body, code, mask, rels):
    """Resolve every masked field in the #115 body and require it to name the expected target."""
    assert len(code) == len(body) and all(code[i] == body[i] for i in range(len(code)) if i not in set(mask))
    got = struct.unpack_from("<Q", data, va_off(data, GOT_SLOT))[0]
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    slot = [l.split() for l in rela.splitlines() if l.lower().startswith("%016x" % GOT_SLOT)]
    assert slot and slot[0][2] == "R_X86_64_RELATIVE" and int(slot[0][-1], 16) == GOT_TARGET, slot
    fdes = {r["start"]: r["end"] for r in fde_extents(data)[1]}
    out = []
    for r in rels:
        field = struct.unpack_from("<i", body, r["offset"])[0]
        resolved = START + r["offset"] + field - r["addend"]
        want = [va for tok, va in RELOC_TARGETS if tok in r["symbol"]]
        assert len(want) == 1 and resolved == want[0], (r, hex(resolved))
        out.append({**r, "resolved_va": hex(resolved)})
    return {"candidate": MATCH, "relocations": out, "relocations_resolved": len(out),
            "got_slot": {"va": hex(GOT_SLOT), "relative_addend": hex(GOT_TARGET), "static_word": hex(got),
                         "fde_extent": [hex(GOT_TARGET), hex(fdes[GOT_TARGET])]}}


if __name__ == "__main__":
    sys.exit(main())
