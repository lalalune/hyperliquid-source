"""Static verifier for RE-008 node #115 Vec<(K, V)>::from_iter(btree_map::IntoIter<K, V>) at 0x3dcf5a0.

Authenticates the #115 ELF, asserts the binary anchors in README.md, builds candidate.rs with rustc 1.95.0
(cdylib, ThinLTO, 16 codegen units, save-temps), compares the post-ThinLTO object section of the from_iter
monomorph with the target FDE outside relocation fields, resolves every relocation in the #115 body, and
compares the LSDA call-site table. No captured binary is executed.
"""
import glob
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--edition=2021", "--crate-type=cdylib", "-C", "opt-level=3", "-C", "overflow-checks=yes",
         "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
COMMON_TARGETS = [
    (lambda s: "do_reserve_and_handle" in s, 0x43BD910),
    (lambda s: s == "_Unwind_Resume", 0x63F0A50),
    (lambda s: s.endswith("raw_vec12handle_error"), 0x64DF498),
    (lambda s: s == "_rjem_malloc", 0x64DF480),
    (lambda s: s == "_rjem_sdallocx", 0x64DF4A0),
    (lambda s: s.endswith("panicking16panic_in_cleanup"), 0x64DF4C0),
]
CASES = [
    {   # record 0: window node115-staking-lifecycle-std-callee-3dcf5a0
        "start": 0x3DCF5A0, "end": 0x3DCF8B1, "candidate": "candidate.rs", "source_hex": "source.hex",
        "crate": "re008_vec_from_btree_iter",
        "callers": {0x3C3E695: (0x3C3D480, 0x3C3F412), 0x3C3EC90: (0x3C3D480, 0x3C3F412)},
        "targets": [(lambda s: "dying_next" in s, 0x390C0C0)],
        "direct": {0x390C0C0: "node115-w20-sysroot-mono-390c0c0", 0x43BD910: "node115-coll-w12-43bd910"},
    },
    {   # record 1: window node115-staking-lifecycle-std-callee-3db1470
        "start": 0x3DB1470, "end": 0x3DB1790, "candidate": "candidate-3db1470.rs", "source_hex": "source-3db1470.hex",
        "crate": "re008_vec_from_btree_iter_88",
        "callers": {0x3C3E4F3: (0x3C3D480, 0x3C3F412), 0x3CDD7AC: (0x3CDD700, 0x3CDDD4A)},
        "targets": [(lambda s: "dying_next" in s, 0x39089D0),
                    (lambda s: "IntoIter" in s and "Drop" in s, 0x39402C0),
                    (lambda s: s.startswith("_ZN4core3ptr") and "drop_in_place" in s and "Vec" in s, 0x3D86C00)],
        "direct": {0x39089D0: "node115-w20-sysroot-mono-39089d0", 0x39402C0: "node115-rsc-39402c0",
                   0x3D86C00: "node115-rsc-3d86c00", 0x43BD910: "node115-coll-w12-43bd910"},
    },
]
GOT = {
    0x64DF498: (0x141E264, "node115-std-141e264"),
    0x64DF480: (0x6355830, "node115-native-w3-tls-0315"),
    0x64DF4A0: (0x635DE30, "node115-native-w3-tls-0320"),
    0x64DF4C0: (0x1680CAB, "node115-std-1680cab"),
}


def _strict_object_pairs_217_2304(pairs):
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


def segments(data):
    ph = struct.unpack_from("<Q", data, 0x20)[0]
    for i in range(struct.unpack_from("<H", data, 0x38)[0]):
        yield struct.unpack_from("<IIQQQQQQ", data, ph + i * 56)


def va_off(data, va):
    for p in segments(data):
        if p[0] == 1 and p[3] <= va < p[3] + p[5]:
            return va - p[3] + p[2]
    raise KeyError(hex(va))


def rel32_callers(data, target):
    hits = []
    for p in segments(data):
        if p[0] != 1 or not p[1] & 1:
            continue
        off, va, size = p[2], p[3], p[5]
        for op in (0xE8, 0xE9):
            j = data.find(bytes([op]), off, off + size - 4)
            while j != -1:
                if va + (j - off) + 5 + struct.unpack_from("<i", data, j + 1)[0] == target:
                    hits.append(va + (j - off))
                j = data.find(bytes([op]), j + 1, off + size - 4)
    return sorted(hits)


def uleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, p


def call_sites(blob, p):
    """Decode an LSDA header (LPStart omitted, optional TType offset) and its uleb128 call-site table."""
    assert blob[p] == 0xFF, blob[p:p + 2].hex()
    q = p + 2
    ttype = None
    if blob[p + 1] != 0xFF:
        ttype, q = uleb(blob, q)
        ttype = {"encoding": blob[p + 1], "base_offset": q - p + ttype}
    assert blob[q] == 0x01, blob[q]
    n, q = uleb(blob, q + 1)
    end = q + n
    rows = []
    while q < end:
        row = []
        for _ in range(4):
            v, q = uleb(blob, q)
            row.append(v)
        rows.append(row)
    assert q == end
    return {"ttype": ttype, "call_site_table_end": end - p, "call_sites": rows}


def registry():
    files = [ROOT / "research/byte-windows.json"] + sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))
    out = {}
    for f in files:
        for w in json.load(open(f)).get("windows", []):
            out[w["id"]] = w
    return out


def anchors(data, c):
    START, END = c["start"], c["end"]
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    fde = [fdes[START]]
    assert fde[0]["end"] == END and fde[0]["lsda"], fde
    body = data[va_off(data, START):va_off(data, END)]
    callers = rel32_callers(data, START)
    assert callers == sorted(c["callers"]), [hex(x) for x in callers]
    for site, (lo, hi) in c["callers"].items():
        assert lo <= site < hi and fdes[lo]["end"] == hi, hex(site)
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    rows = {int(l.split()[0], 16): l.split() for l in rela.splitlines() if re.match(r"[0-9a-f]{16} ", l)}
    reg = registry()
    got = {}
    for slot, (dest, wid) in GOT.items():
        r = rows[slot]
        assert r[2] == "R_X86_64_RELATIVE" and int(r[-1], 16) == dest, r
        assert reg[wid]["start"] == dest, wid
        got[hex(slot)] = {"relative": hex(dest), "window": wid, "label": reg[wid]["label"]}
    for va, wid in c["direct"].items():
        assert reg[wid]["start"] == va, wid
    stub = data[va_off(data, 0x63F0A50):va_off(data, 0x63F0A50) + 6]
    assert stub[:2] == bytes([0xFF, 0x25])
    slot = 0x63F0A50 + 6 + struct.unpack_from("<i", stub, 2)[0]
    assert rows[slot][2] == "R_X86_64_JUMP_SLOT" and rows[slot][4].split("@")[0] == "_Unwind_Resume", rows[slot]
    lsda_off = va_off(data, fde[0]["lsda"])
    lsda = call_sites(data, lsda_off)
    return {
        "fde": [hex(START), hex(END)], "lsda_va": hex(fde[0]["lsda"]), "lsda": lsda,
        "rel32_callers": {hex(k): [hex(x) for x in v] for k, v in sorted(c["callers"].items())},
        "got_slots": got, "unwind_resume_plt": {"stub": "0x63f0a50", "jump_slot": hex(slot)},
        "direct_windows": {hex(k): v for k, v in c["direct"].items()},
    }, body, (data, lsda_off)


def build(tmp, c):
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=" + c["crate"], str(HERE / c["candidate"]), "-o", "lib.so"],
                   cwd=tmp, check=True, capture_output=True)
    found = []
    for obj in sorted(Path(tmp).glob("lib." + c["crate"] + ".*.rcgu.o")):
        heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
        for l in heads.splitlines():
            parts = l.split()
            if re.match(r"\s*\d+ ", l) and "SpecFromIterNested" in parts[1] and "from_iter" in parts[1]:
                found.append((obj, parts[1]))
    assert len(found) == 2 and found[0][0] == found[1][0], found
    obj = found[0][0]
    text = next(s for o, s in found if s.startswith(".text."))
    lsda = next(s for o, s in found if s.startswith(".gcc_except_table."))

    def section(name):
        out = Path(tmp) / "sec.bin"
        subprocess.run(["objcopy", "-O", "binary", "-j", name, str(obj), str(out)], check=True)
        return out.read_bytes()

    code = section(text)
    rels = subprocess.run(["objdump", "-r", "-j", text, str(obj)], capture_output=True, text=True, check=True).stdout
    rows = []
    for l in rels.splitlines():
        m = re.match(r"([0-9a-f]{16}) R_X86_64_(\w+)\s+(\S+?)([-+]0x[0-9a-f]+)?$", l.strip())
        if m:
            assert m.group(2) in KINDS, l
            rows.append({"offset": int(m.group(1), 16), "kind": KINDS[m.group(2)], "width": 4,
                         "addend": int(m.group(4) or "0", 16), "symbol": m.group(3)})
    lrel = subprocess.run(["objdump", "-r", "-j", lsda, str(obj)], capture_output=True, text=True, check=True).stdout
    assert "R_X86_64" not in lrel, lrel
    return ver, text, code, rows, section(lsda)


def check(data, c):
    anc, body, (_, lsda_off) = anchors(data, c)
    with tempfile.TemporaryDirectory() as tmp:
        ver, sym, code, rels, lsda_src = build(tmp, c)
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    assert len(code) == len(body), (len(code), len(body))
    diffs = [i for i in range(len(code)) if code[i] != body[i] and i not in mask]
    resolved = []
    for r in rels:
        va = c["start"] + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]
        want = [t for pred, t in c["targets"] + COMMON_TARGETS if pred(r["symbol"])]
        assert len(want) == 1 and va == want[0], (r, hex(va))
        resolved.append({**r, "resolved_va": hex(va)})
    lsda_src_decoded = call_sites(lsda_src, 0)
    lsda_target = data[lsda_off:lsda_off + len(lsda_src)]
    build_cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-name=" + c["crate"], c["candidate"], "-o", "lib.so"]
    report = {
        "rustc": ver, "build": build_cmd, "source_symbol": sym,
        "target_body_sha256": hashlib.sha256(body).hexdigest(), "source_body_sha256": hashlib.sha256(code).hexdigest(),
        "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
        "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))), "anchors": anc,
        "relocations": resolved, "lsda_bytes": len(lsda_src), "lsda_equal": lsda_src == lsda_target,
        "lsda_source_decoded": lsda_src_decoded,
    }
    assert not diffs and report["lsda_equal"], report
    record = {"start": c["start"], "end": c["end"], "file_offset": va_off(data, c["start"]), "source_offset": 0,
              "symbol": sym, "candidate": c["candidate"], "build": build_cmd,
              "candidate_sha256": hashlib.sha256((HERE / c["candidate"]).read_bytes()).hexdigest(),
              "source": c["source_hex"], "source_body_sha256": report["source_body_sha256"],
              "target_body_sha256": report["target_body_sha256"],
              "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in rels],
              "resolved_relocations": resolved}
    return ver, code, report, record


def main():
    data = load()
    reports, recs = [], []
    for c in CASES:
        ver, code, report, record = check(data, c)
        if "--write" in sys.argv:
            (HERE / c["source_hex"]).write_text(code.hex() + chr(10))
        assert (HERE / c["source_hex"]).read_text().strip() == code.hex(), c["source_hex"] + " is stale"
        reports.append(report)
        recs.append(record)
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
               "records": recs}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + chr(10))
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304) == records, "records.json is stale"
    print(json.dumps({"cases": reports}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
