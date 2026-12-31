"""Static verifier for RE-008 node #115 L1Map<K, V>::entry (0x3cd6600) and its Vec from_iter callee (0x3da86b0).

Authenticates the #115 ELF, checks the binary anchors in README.md (FDEs with LSDAs, every rel32 caller and its
FDE, GOT slots, registered destination windows), checks that l1map.rs is src/node115-base/src/l1_map.rs verbatim
plus an appended block of three users, builds candidate.rs (cdylib, ThinLTO, 16 codegen units, save-temps) with
rustc 1.95.0, compares the post-ThinLTO object section of each function with its target FDE outside relocation
fields, resolves every relocation in the #115 bodies and compares the LSDAs. The from_iter instance is the one
that the entry relocation at the 0x3da86b0 call names. It also builds control-other-module.rs (same source, users
in another module) as a recorded negative control for entry. No captured binary is executed.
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
LINK = ["-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
FROM_ITER = re.compile(r"vec\.\.spec_from_iter")
ENTRY = {
    "start": 0x3CD6600, "end": 0x3CD6A4F, "source_hex": "source.hex", "binding": "t",
    "callers": {0x3C35F86: (0x3C35A10, 0x3C35FDB), 0x3C3CDEC: (0x3C3C260, 0x3C3CFB1),
                0x3CE3679: (0x3CE3660, 0x3CE37C7)},
    "targets": [
        (lambda s: bool(FROM_ITER.search(s)), 0x3DA86B0),
        (lambda s: "IntoIter" in s and "dying_next" in s, 0x3905A40),
        (lambda s: "binary_search_by" in s, 0x4552BA0),
        (lambda s: "BTreeMap" in s and "from_iter" in s, 0x3891B30),
        (lambda s: s == "_rjem_sdallocx", 0x64DF4A0),
        (lambda s: s == "memcmp", 0x64DFB50),
        (lambda s: s == "_Unwind_Resume", 0x63F0A50),
    ],
}
VEC = {
    "start": 0x3DA86B0, "end": 0x3DA8951, "source_hex": "source-3da86b0.hex", "binding": "T",
    "callers": {0x3C3636C: (0x3C35FE0, 0x3C36B95), 0x3C3660F: (0x3C35FE0, 0x3C36B95),
                0x3C367B8: (0x3C35FE0, 0x3C36B95), 0x3C369D6: (0x3C35FE0, 0x3C36B95),
                0x3CD66C4: (0x3CD6600, 0x3CD6A4F)},
    "targets": [
        (lambda s: "IntoIter" in s and "dying_next" in s, 0x3905A40),
        (lambda s: "do_reserve_and_handle" in s, 0x43BD910),
        (lambda s: s.endswith("handle_error"), 0x64DF498),
        (lambda s: s == "_rjem_malloc", 0x64DF480),
        (lambda s: s.endswith("panic_in_cleanup"), 0x64DF4C0),
        (lambda s: s == "_rjem_sdallocx", 0x64DF4A0),
        (lambda s: s == "_Unwind_Resume", 0x63F0A50),
    ],
}
GOT = {
    0x64DF480: (0x6355830, "node115-native-w3-tls-0315"),
    0x64DF498: (0x141E264, "node115-std-141e264"),
    0x64DF4A0: (0x635DE30, "node115-native-w3-tls-0320"),
    0x64DF4C0: (0x1680CAB, "node115-std-1680cab"),
}
DIRECT = {0x3905A40: "node115-rust-vendor-w5-rust-alloc-3905a40", 0x4552BA0: "node115-foundation-map-search-4552ba0",
          0x3891B30: "node115-fde-twin-3891b30", 0x43BD910: "node115-coll-w12-43bd910"}
OWN = [0x3CD6600, 0x3DA86B0]
EVIDENCE = "research/work-items/RE-008-node115-lifecycle-l1map-entry/records.json"


def _strict_object_pairs_224_0234(pairs):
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


def anchors(data):
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    rows = {int(l.split()[0], 16): l.split() for l in rela.splitlines() if re.match(r"[0-9a-f]{16} ", l)}
    reg = registry()
    got = {}
    for slot, (dest, wid) in GOT.items():
        r = rows[slot]
        assert r[2] == "R_X86_64_RELATIVE" and int(r[-1], 16) == dest, r
        assert reg[wid]["start"] == dest, wid
        got[hex(slot)] = {"relative": hex(dest), "window": wid}
    r = rows[0x64DFB50]
    assert r[2] == "R_X86_64_GLOB_DAT" and r[4].split("@")[0] == "memcmp", r
    got["0x64dfb50"] = {"glob_dat": "memcmp"}
    for va, wid in DIRECT.items():
        assert reg[wid]["start"] == va, wid
    for va in OWN:
        others = [w["id"] for w in reg.values() if w.get("target") == "node115" and w["start"] == va
                  and w["evidence"] != EVIDENCE]
        assert not others, (hex(va), others)
    stub = data[va_off(data, 0x63F0A50):va_off(data, 0x63F0A50) + 6]
    assert stub[:2] == bytes([0xFF, 0x25])
    slot = 0x63F0A50 + 6 + struct.unpack_from("<i", stub, 2)[0]
    assert rows[slot][2] == "R_X86_64_JUMP_SLOT" and rows[slot][4].split("@")[0] == "_Unwind_Resume", rows[slot]
    out = {"got_slots": got, "unwind_resume_plt": {"stub": "0x63f0a50", "jump_slot": hex(slot)},
           "direct_windows": {hex(k): v for k, v in DIRECT.items()}, "functions": []}
    for case in (ENTRY, VEC):
        fde = fdes[case["start"]]
        assert fde["end"] == case["end"] and fde["lsda"], fde
        callers = rel32_callers(data, case["start"])
        assert callers == sorted(case["callers"]), [hex(x) for x in callers]
        for site, (lo, hi) in case["callers"].items():
            assert lo <= site < hi and fdes[lo]["end"] == hi, hex(site)
        case["body"] = data[va_off(data, case["start"]):va_off(data, case["end"])]
        case["lsda_off"] = va_off(data, fde["lsda"])
        out["functions"].append({"fde": [hex(case["start"]), hex(case["end"])], "lsda_va": hex(fde["lsda"]),
                                 "lsda": call_sites(data, case["lsda_off"]),
                                 "rel32_callers": {hex(k): [hex(x) for x in v] for k, v in sorted(case["callers"].items())}})
    return out


def sections(tmp, crate):
    found = {}
    for obj in sorted(Path(tmp).glob("*." + crate + ".*.rcgu.o")):
        heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
        for l in heads.splitlines():
            parts = l.split()
            if re.match(r"\s*\d+ ", l):
                found.setdefault(parts[1], []).append(obj)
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


def binding(obj, sym):
    syms = subprocess.run(["nm", str(obj)], capture_output=True, text=True, check=True).stdout
    return sorted({l.split()[-2] for l in syms.splitlines() if l.split()[-1] == sym})


def function(tmp, secs, sym):
    """Object bytes, relocations, LSDA bytes and symbol binding of one function-section symbol."""
    objs = secs[".text." + sym]
    assert len(objs) == 1, objs
    obj = objs[0]
    assert secs[".gcc_except_table." + sym] == [obj]
    lrel = subprocess.run(["objdump", "-r", "-j", ".gcc_except_table." + sym, str(obj)],
                          capture_output=True, text=True, check=True).stdout
    assert "R_X86_64" not in lrel, lrel
    return (section(tmp, obj, ".text." + sym), relocs(obj, ".text." + sym),
            section(tmp, obj, ".gcc_except_table." + sym), binding(obj, sym))


def build(tmp, src, crate):
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=" + crate, str(HERE / src), "-o", crate + ".so", *LINK],
                   cwd=tmp, check=True, capture_output=True)
    secs = sections(tmp, crate)
    entry = [s[len(".text."):] for s in secs if s.startswith(".text.") and re.search(r"L1Map.*5entry", s)]
    assert len(entry) == 1, entry
    out = {"entry": (entry[0], *function(tmp, secs, entry[0]))}
    called = sorted({r["symbol"] for r in out["entry"][2] if FROM_ITER.search(r["symbol"])})
    assert len(called) == 1, called
    out["vec"] = (called[0], *function(tmp, secs, called[0]))
    return out


def compare(data, case, built):
    sym, code, rels, lsda_src, bind = built
    body = case["body"]
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    assert len(code) == len(body), (len(code), len(body))
    diffs = [i for i in range(len(code)) if code[i] != body[i] and i not in mask]
    resolved = []
    for r in rels:
        va = case["start"] + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]
        want = [t for pred, t in case["targets"] if pred(r["symbol"])]
        assert len(want) == 1 and va == want[0], (r, hex(va))
        resolved.append({**r, "resolved_va": hex(va)})
    report = {
        "fde": [hex(case["start"]), hex(case["end"])], "source_symbol": sym, "source_symbol_binding": bind,
        "target_body_sha256": hashlib.sha256(body).hexdigest(), "source_body_sha256": hashlib.sha256(code).hexdigest(),
        "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
        "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))), "relocations": resolved,
        "lsda_bytes": len(lsda_src), "lsda_equal": lsda_src == data[case["lsda_off"]:case["lsda_off"] + len(lsda_src)],
        "lsda_source_decoded": call_sites(lsda_src, 0),
    }
    assert not diffs and report["lsda_equal"] and bind == [case["binding"]], report
    if "--write" in sys.argv:
        (HERE / case["source_hex"]).write_text(code.hex() + chr(10))
    assert (HERE / case["source_hex"]).read_text().strip() == code.hex(), case["source_hex"] + " is stale"
    return report, resolved, rels


def main():
    data = load()
    anc = anchors(data)
    head = (HERE / "l1map.rs").read_text().split(MARKER)[0]
    assert head.rstrip(chr(10)) == FOUNDATION.read_text().rstrip(chr(10)), "l1map.rs prefix differs from l1_map.rs"
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        built = build(tmp, "candidate.rs", "down")
        ctl = build(tmp, "control-other-module.rs", "ctl")
    build_cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "candidate.rs", "-o", "down.so", *LINK]
    reports, recs = [], []
    for case, key in ((ENTRY, "entry"), (VEC, "vec")):
        report, resolved, rels = compare(data, case, built[key])
        reports.append(report)
        recs.append({"start": case["start"], "end": case["end"], "file_offset": va_off(data, case["start"]),
                     "source_offset": 0, "symbol": report["source_symbol"], "candidate": "candidate.rs",
                     "module": "l1map.rs", "build": build_cmd,
                     "candidate_sha256": hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest(),
                     "module_sha256": hashlib.sha256((HERE / "l1map.rs").read_bytes()).hexdigest(),
                     "source": case["source_hex"], "source_body_sha256": report["source_body_sha256"],
                     "target_body_sha256": report["target_body_sha256"],
                     "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in rels],
                     "resolved_relocations": resolved})
    csym, ccode, crels, clsda, cbind = ctl["entry"]
    body = ENTRY["body"]
    cmask = {i for r in crels for i in range(r["offset"], r["offset"] + 4)}
    cdiffs = [i for i in range(min(len(ccode), len(body))) if ccode[i] != body[i] and i not in cmask]
    control = {"source": "control-other-module.rs", "symbol_binding": cbind, "length": len(ccode),
               "nonreloc_diffs": len(cdiffs), "diff_offsets": [hex(i) for i in cdiffs],
               "lsda_equal": clsda == data[ENTRY["lsda_off"]:ENTRY["lsda_off"] + len(clsda)]}
    assert cdiffs and cbind == ["T"], control
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
               "records": recs}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + chr(10))
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234) == records, "records.json is stale"
    print(json.dumps({"rustc": ver, "build": build_cmd, "anchors": anc, "functions": reports,
                      "negative_control_other_module": control}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
