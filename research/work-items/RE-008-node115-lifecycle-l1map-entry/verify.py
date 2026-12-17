"""Static verifier for RE-008 node #115 L1Map<K, V>::entry at 0x3cd6600 (validator lifecycle callee chain).

Authenticates the #115 ELF, checks the binary anchors in README.md (FDE with LSDA, the three rel32 callers and
their FDEs, GOT slots, registered destination windows), checks that l1map.rs is src/node115-base/src/l1_map.rs
verbatim plus an appended block of three users, builds candidate.rs (cdylib, ThinLTO, 16 codegen units,
save-temps) with rustc 1.95.0, compares the post-ThinLTO object section of L1Map::entry with the target FDE
outside relocation fields, resolves every relocation in the #115 body and compares the LSDA. It also builds
control-other-module.rs (same source, users in another module) as a recorded negative control.
No captured binary is executed.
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
from fde_extents import fde_extents

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FOUNDATION = ROOT / "src/node115-base/src/l1_map.rs"
MARKER = "// ---- Appended by RE-008-node115-lifecycle-l1map-entry"
FLAGS = ["--edition=2024", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--crate-type=cdylib",
         "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
START, END = 0x3CD6600, 0x3CD6A4F
CALLERS = {0x3C35F86: (0x3C35A10, 0x3C35FDB), 0x3C3CDEC: (0x3C3C260, 0x3C3CFB1), 0x3CE3679: (0x3CE3660, 0x3CE37C7)}
TARGETS = [
    (lambda s: "vec..spec_from_iter" in s and "VecDeque" not in s, 0x3DA86B0),
    (lambda s: "IntoIter" in s and "dying_next" in s, 0x3905A40),
    (lambda s: "binary_search_by" in s, 0x4552BA0),
    (lambda s: "BTreeMap" in s and "from_iter" in s, 0x3891B30),
    (lambda s: s == "_rjem_sdallocx", 0x64DF4A0),
    (lambda s: s == "memcmp", 0x64DFB50),
    (lambda s: s == "_Unwind_Resume", 0x63F0A50),
]
DIRECT = {0x3905A40: "node115-rust-vendor-w5-rust-alloc-3905a40", 0x4552BA0: "node115-foundation-map-search-4552ba0",
          0x3891B30: "node115-fde-twin-3891b30"}
UNREGISTERED = [0x3DA86B0, START]
SYM = re.compile(r"L1Map.*5entry")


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


def anchors(data):
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    fde = fdes[START]
    assert fde["end"] == END and fde["lsda"], fde
    body = data[va_off(data, START):va_off(data, END)]
    callers = rel32_callers(data, START)
    assert callers == sorted(CALLERS), [hex(x) for x in callers]
    for site, (lo, hi) in CALLERS.items():
        assert lo <= site < hi and fdes[lo]["end"] == hi, hex(site)
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    rows = {int(l.split()[0], 16): l.split() for l in rela.splitlines() if re.match(r"[0-9a-f]{16} ", l)}
    reg = registry()
    starts = {w["start"] for w in reg.values() if w.get("target", "node115") == "node115"}
    r = rows[0x64DF4A0]
    assert r[2] == "R_X86_64_RELATIVE" and int(r[-1], 16) == 0x635DE30, r
    assert reg["node115-native-w3-tls-0320"]["start"] == 0x635DE30
    r = rows[0x64DFB50]
    assert r[2] == "R_X86_64_GLOB_DAT" and r[4].split("@")[0] == "memcmp", r
    for va, wid in DIRECT.items():
        assert reg[wid]["start"] == va, wid
    for va in UNREGISTERED:
        assert va not in starts, hex(va)
    stub = data[va_off(data, 0x63F0A50):va_off(data, 0x63F0A50) + 6]
    assert stub[:2] == bytes([0xFF, 0x25])
    slot = 0x63F0A50 + 6 + struct.unpack_from("<i", stub, 2)[0]
    assert rows[slot][2] == "R_X86_64_JUMP_SLOT" and rows[slot][4].split("@")[0] == "_Unwind_Resume", rows[slot]
    lsda_off = va_off(data, fde["lsda"])
    return {
        "fde": [hex(START), hex(END)], "lsda_va": hex(fde["lsda"]), "lsda": call_sites(data, lsda_off),
        "rel32_callers": {hex(k): [hex(x) for x in v] for k, v in sorted(CALLERS.items())},
        "got_slots": {"0x64df4a0": {"relative": "0x635de30", "window": "node115-native-w3-tls-0320"},
                      "0x64dfb50": {"glob_dat": "memcmp"}},
        "unwind_resume_plt": {"stub": "0x63f0a50", "jump_slot": hex(slot)},
        "direct_windows": {hex(k): v for k, v in DIRECT.items()},
        "unregistered_destinations": ["0x3da86b0"],
    }, body, lsda_off


def objects(tmp, crate):
    found = []
    for obj in sorted(Path(tmp).glob("*." + crate + ".*.rcgu.o")):
        heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
        for l in heads.splitlines():
            parts = l.split()
            if re.match(r"\s*\d+ ", l) and SYM.search(parts[1]):
                found.append((obj, parts[1]))
    return found


def section(tmp, obj, name):
    out = Path(tmp) / "sec.bin"
    subprocess.run(["objcopy", "-O", "binary", "-j", name, str(obj), str(out)], check=True)
    return out.read_bytes()


def relocs(obj, name):
    text = subprocess.run(["objdump", "-r", "-j", name, str(obj)], capture_output=True, text=True, check=True).stdout
    rows = []
    for l in text.splitlines():
        m = re.match(r"([0-9a-f]{16}) R_X86_64_(\w+)\s+(\S+?)([-+]0x[0-9a-f]+)?$", l.strip())
        if m:
            assert m.group(2) in KINDS, l
            rows.append({"offset": int(m.group(1), 16), "kind": KINDS[m.group(2)], "width": 4,
                         "addend": int(m.group(4) or "0", 16), "symbol": m.group(3)})
    return rows


def binding(obj):
    syms = subprocess.run(["nm", str(obj)], capture_output=True, text=True, check=True).stdout
    return sorted({l.split()[-2] for l in syms.splitlines() if SYM.search(l) and l.split()[-2] in "tT"})


def build(tmp, src, crate):
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=" + crate, str(HERE / src), "-o", crate + ".so",
                    "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"], cwd=tmp, check=True, capture_output=True)
    found = objects(tmp, crate)
    assert len(found) == 2 and found[0][0] == found[1][0], found
    obj = found[0][0]
    text = next(s for o, s in found if s.startswith(".text."))
    lsda = next(s for o, s in found if s.startswith(".gcc_except_table."))
    lrel = subprocess.run(["objdump", "-r", "-j", lsda, str(obj)], capture_output=True, text=True, check=True).stdout
    assert "R_X86_64" not in lrel, lrel
    return text, section(tmp, obj, text), relocs(obj, text), section(tmp, obj, lsda), binding(obj)


def main():
    data = load()
    anc, body, lsda_off = anchors(data)
    head = (HERE / "l1map.rs").read_text().split(MARKER)[0]
    assert head.rstrip(chr(10)) == FOUNDATION.read_text().rstrip(chr(10)), "l1map.rs prefix differs from l1_map.rs"
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        sym, code, rels, lsda_src, bind = build(tmp, "candidate.rs", "down")
        csym, ccode, crels, clsda, cbind = build(tmp, "control-other-module.rs", "ctl")
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    assert len(code) == len(body), (len(code), len(body))
    diffs = [i for i in range(len(code)) if code[i] != body[i] and i not in mask]
    resolved = []
    for r in rels:
        va = START + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]
        want = [t for pred, t in TARGETS if pred(r["symbol"])]
        assert len(want) == 1 and va == want[0], (r, hex(va))
        resolved.append({**r, "resolved_va": hex(va)})
    lsda_target = data[lsda_off:lsda_off + len(lsda_src)]
    cmask = {i for r in crels for i in range(r["offset"], r["offset"] + 4)}
    cdiffs = [i for i in range(min(len(ccode), len(body))) if ccode[i] != body[i] and i not in cmask]
    build_cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "candidate.rs", "-o", "down.so",
                 "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
    report = {
        "rustc": ver, "build": build_cmd, "source_symbol": sym, "source_symbol_binding": bind,
        "target_body_sha256": hashlib.sha256(body).hexdigest(), "source_body_sha256": hashlib.sha256(code).hexdigest(),
        "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
        "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))), "anchors": anc,
        "relocations": resolved, "lsda_bytes": len(lsda_src), "lsda_equal": lsda_src == lsda_target,
        "lsda_source_decoded": call_sites(lsda_src, 0),
        "negative_control_other_module": {"source": "control-other-module.rs", "symbol_binding": cbind,
                                          "length": len(ccode), "nonreloc_diffs": len(cdiffs),
                                          "diff_offsets": [hex(i) for i in cdiffs],
                                          "lsda_equal": clsda == data[lsda_off:lsda_off + len(clsda)]},
    }
    assert not diffs and report["lsda_equal"] and bind == ["t"], report
    assert cdiffs and cbind == ["T"], report["negative_control_other_module"]
    record = {"start": START, "end": END, "file_offset": va_off(data, START), "source_offset": 0,
              "symbol": sym, "candidate": "candidate.rs", "module": "l1map.rs", "build": build_cmd,
              "candidate_sha256": hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest(),
              "module_sha256": hashlib.sha256((HERE / "l1map.rs").read_bytes()).hexdigest(),
              "source": "source.hex", "source_body_sha256": report["source_body_sha256"],
              "target_body_sha256": report["target_body_sha256"],
              "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in rels],
              "resolved_relocations": resolved}
    if "--write" in sys.argv:
        (HERE / "source.hex").write_text(code.hex() + chr(10))
    assert (HERE / "source.hex").read_text().strip() == code.hex(), "source.hex is stale"
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
               "records": [record]}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + chr(10))
    assert json.loads((HERE / "records.json").read_text()) == records, "records.json is stale"
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
