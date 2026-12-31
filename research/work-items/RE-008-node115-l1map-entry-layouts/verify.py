"""Static verifier for RE-008 node #115 L1Map<K, V>::entry instances matched by a layout sweep.

Authenticates the #115 ELF, checks that l1map.rs is src/node115-base/src/l1_map.rs verbatim plus appended users,
builds candidate.rs (cdylib, ThinLTO, 16 codegen units, save-temps) with rustc 1.95.0, finds the L1Map::entry
symbol that each layout user calls, and compares it with every target FDE listed for that layout outside
relocation fields. Every relocation must resolve consistently: Rust callees to FDE starts, _rjem_sdallocx to the
GOT slot that holds the registered sdallocx window, memcmp to its GLOB_DAT slot, _Unwind_Resume to its PLT stub.
LSDAs must be byte-equal. No captured binary is executed.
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
MARKER = "// ---- Appended by RE-008-node115-l1map-entry-layouts"
EVIDENCE = "research/work-items/RE-008-node115-l1map-entry-layouts/records.json"
FLAGS = ["--edition=2024", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--crate-type=cdylib",
         "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]
LINK = ["-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
LAYOUTS = {
    "k64_v64": {"key": "u64", "value": "u64", "targets": [0x2DB7040, 0x2DB7420]},
    "ka20_v64": {"key": "[u8; 20]", "value": "u64", "targets": [0x2DBAB40, 0x3CD0030]},
    "ks_va20": {"key": "String", "value": "[u8; 20]", "targets": [0x3CC9C90]},
    "k64_vq3": {"key": "u64", "value": "[u64; 3]", "targets": [0x3CCABB0]},
    "k64_vq6": {"key": "u64", "value": "[u64; 6]", "targets": [0x3CD7AA0]},
    "ka32_vs3": {"key": "[u8; 32]", "value": "(String, String, String)", "targets": [0x2DB2090]},
    "ka20_m80": {"key": "[u8; 20]", "value": "M80", "targets": [0x3CCB770]},
    "k64_vs3q2": {"key": "u64", "value": "(std::collections::BTreeSet<u64>, [u64; 8])", "targets": [0x3CCCB60]},
    "ka20_vmap": {"key": "[u8; 20]", "value": "L1Map<[u8; 32], [u64; 8]>", "targets": [0x2DB1CB0, 0x2DB23F0, 0x2DB38B0, 0x2DB9660, 0x2DBA200, 0x3CD5840]},
    "ka32_vm72": {"key": "[u8; 32]", "value": "(L1Map<u64, [u64; 3]>, [u64; 5])", "targets": [0x3CC8AF0], "binding": "T"},
    "knz_vr128": {"key": "NonZeroI64", "value": "R128", "targets": [0x2DB1040, 0x2DB9E30, 0x4DC42F0, 0x4DC52B0], "binding": "T"},
    "k64_vm160": {"key": "u64", "value": "(L1Map<u64, [u32; 2]>, [u64; 16])", "targets": [0x4DC31D0], "binding": "T"},
    "ki32_vv16": {"key": "i32", "value": "Vec<[u64; 2]>", "targets": [0x4DC2420], "binding": "T"},
    "k64_vs128": {"key": "u64", "value": "S128", "targets": [0x2DB7800], "binding": "T"},
    "ka16_v64": {"key": "[u8; 16]", "value": "u64", "targets": [0x3CD39B0]},
    "ka20_vv104": {"key": "[u8; 20]", "value": "V104", "targets": [0x3CD5240], "binding": "T"},
    "kt48_vm64": {"key": "([u8; 32], u64, u64)", "value": "(L1Map<u64, [u64; 11]>, [u64; 4])", "targets": [0x2DB6BA0], "binding": "T"},
}
IMPORTS = {"_Unwind_Resume": 0x63F0A50, "_rjem_sdallocx": 0x64DF4A0, "memcmp": 0x64DFB50, "_rjem_malloc": 0x64DF480,
           "handle_error": 0x64DF498, "panic_in_cleanup": 0x64DF4C0, "handle_alloc_error": 0x64DF490}
GOT_RELATIVE = {0x64DF4A0: (0x635DE30, "node115-native-w3-tls-0320"), 0x64DF480: (0x6355830, "node115-native-w3-tls-0315"),
                0x64DF498: (0x141E264, "node115-std-141e264"), 0x64DF4C0: (0x1680CAB, "node115-std-1680cab"),
                0x64DF490: (0x141E251, "node115-reserve-failure-141e251")}
CALLEES = [("ks_va20", r"vec\.\.spec_from_iter", 0x3DD33C0), ("ks_va20", r"binary_search_by", 0x4556EA0),
           ("ks_va20", r"BTreeMap.*FromIterator.*from_iter", 0x38825B0),
           ("k64_vs3q2", r"BTreeMap.*Drop.*4drop", 0x392FCF0)]
BRIDGE = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--crate-type=rlib", "--crate-name=bridge"]
RELATIVE = {}


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def import_name(sym):
    for name in IMPORTS:
        if sym == name or sym.endswith(name):
            return name
    return None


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


def imports(data):
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    rows = {int(l.split()[0], 16): l.split() for l in rela.splitlines() if re.match(r"[0-9a-f]{16} ", l)}
    reg = registry()
    got = {}
    for slot, (dest, wid) in GOT_RELATIVE.items():
        r = rows[slot]
        assert r[2] == "R_X86_64_RELATIVE" and int(r[-1], 16) == dest, r
        assert reg[wid]["start"] == dest, wid
        got[hex(slot)] = "R_X86_64_RELATIVE " + hex(dest) + " (" + wid + ")"
    RELATIVE.update({k: int(v[-1], 16) for k, v in rows.items() if v[2] == "R_X86_64_RELATIVE"})
    r = rows[0x64DFB50]
    assert r[2] == "R_X86_64_GLOB_DAT" and r[4].split("@")[0] == "memcmp", r
    stub = data[va_off(data, 0x63F0A50):va_off(data, 0x63F0A50) + 6]
    assert stub[:2] == bytes([0xFF, 0x25])
    slot = 0x63F0A50 + 6 + struct.unpack_from("<i", stub, 2)[0]
    assert rows[slot][2] == "R_X86_64_JUMP_SLOT" and rows[slot][4].split("@")[0] == "_Unwind_Resume", rows[slot]
    return {**got, "0x64dfb50": "R_X86_64_GLOB_DAT memcmp", "0x63f0a50": "PLT stub, JUMP_SLOT " + hex(slot) + " _Unwind_Resume"}, reg


def sections(tmp):
    found = {}
    for obj in sorted(Path(tmp).glob("*.down.*.rcgu.o")):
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
            sym = m.group(3)
            if sym.startswith(".text."):
                sym = sym[len(".text."):]
            rows.append({"offset": int(m.group(1), 16), "kind": KINDS[m.group(2)], "width": 4,
                         "addend": int(m.group(4) or "0", 16), "symbol": sym})
    return rows


def binding(obj, sym):
    syms = subprocess.run(["nm", str(obj)], capture_output=True, text=True, check=True).stdout
    return sorted({l.split()[-2] for l in syms.splitlines() if l.split()[-1] == sym})


def extract(tmp, secs, sym):
    (obj,) = secs[".text." + sym]
    lsda = None
    if ".gcc_except_table." + sym in secs:
        assert secs[".gcc_except_table." + sym] == [obj]
        lrel = subprocess.run(["objdump", "-r", "-j", ".gcc_except_table." + sym, str(obj)],
                              capture_output=True, text=True, check=True).stdout
        assert "R_X86_64" not in lrel, lrel
        lsda = section(tmp, obj, ".gcc_except_table." + sym)
    return sym, section(tmp, obj, ".text." + sym), relocs(obj, ".text." + sym), lsda, binding(obj, sym)


def build(tmp):
    subprocess.run(["rustc", "+1.95.0", *BRIDGE, str(HERE / "bridge.rs"), "-o", "libbridge.rlib"],
                   cwd=tmp, check=True, capture_output=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                    str(HERE / "candidate.rs"), "-o", "down.so", *LINK], cwd=tmp, check=True, capture_output=True)
    secs = sections(tmp)
    out = {}
    for name in LAYOUTS:
        entries = set()
        for user in ("_a", "_b", "_c"):
            (obj,) = secs[".text." + name + user]
            entries |= {r["symbol"] for r in relocs(obj, ".text." + name + user) if re.search(r"L1Map.*5entry", r["symbol"])}
        assert len(entries) == 1, (name, entries)
        out[name] = extract(tmp, secs, entries.pop())
    for name, pattern, _ in CALLEES:
        called = sorted({r["symbol"] for r in out[name][2] if re.search(pattern, r["symbol"])})
        assert len(called) == 1, (name, pattern, called)
        out[(name, pattern)] = extract(tmp, secs, called[0])
    return out


def compare(data, fdes, by_start, built, start, hexname, label):
    """Compare one compiled function with the #115 FDE at start; return (report, record)."""
    sym, code, rels, lsda_src, bind = built
    fde = fdes[start]
    end = fde["end"]
    assert end - start == len(code), (hex(start), end - start, len(code))
    assert bool(fde["lsda"]) == (lsda_src is not None), (hex(start), fde["lsda"])
    others = [w["id"] for w in by_start.get(start, []) if w["evidence"] != EVIDENCE]
    assert not others, (hex(start), others)
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    body = data[va_off(data, start):va_off(data, end)]
    diffs = [i for i in range(len(code)) if code[i] != body[i] and i not in mask]
    resolved, seen = [], {}
    for r in rels:
        va = start + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]
        imp = import_name(r["symbol"])
        if imp:
            assert va == IMPORTS[imp], (hex(start), r, hex(va))
        elif r["kind"] == 9:
            assert RELATIVE.get(va) in fdes, (hex(start), r, hex(va))
        else:
            assert r["kind"] == 4 and va in fdes, (hex(start), r, hex(va))
        assert seen.setdefault(r["symbol"], va) == va, (hex(start), r)
        dest = RELATIVE[va] if r["kind"] == 9 and not imp else va
        own = [w["id"] for w in by_start.get(dest, []) if w["evidence"] != EVIDENCE]
        row = {**r, "resolved_va": hex(va), "registered_windows": own}
        if dest != va:
            row["got_relative_target"] = hex(dest)
        resolved.append(row)
    lsda_equal = None
    if lsda_src is not None:
        lsda_off = va_off(data, fde["lsda"])
        lsda_equal = lsda_src == data[lsda_off:lsda_off + len(lsda_src)]
    assert not diffs and lsda_equal in (True, None), (hex(start), diffs[:5], lsda_equal)
    if "--write" in sys.argv:
        (HERE / hexname).write_text(code.hex() + chr(10))
    assert (HERE / hexname).read_text().strip() == code.hex(), hexname + " is stale"
    report = {"role": label, "fde": [hex(start), hex(end)], "source_symbol": sym, "source_symbol_binding": bind,
              "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
              "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))),
              "target_body_sha256": hashlib.sha256(body).hexdigest(),
              "source_body_sha256": hashlib.sha256(code).hexdigest(),
              "lsda_va": hex(fde["lsda"]) if fde["lsda"] else None,
              "lsda_bytes": len(lsda_src) if lsda_src is not None else 0, "lsda_equal": lsda_equal,
              "rel32_callers": [hex(c) for c in rel32_callers(data, start)], "relocations": resolved}
    record = {"start": start, "end": end, "file_offset": va_off(data, start), "source_offset": 0, "role": label,
              "symbol": sym, "candidate": "candidate.rs", "module": "l1map.rs", "source": hexname,
              "source_body_sha256": report["source_body_sha256"], "target_body_sha256": report["target_body_sha256"],
              "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in rels],
              "resolved_relocations": [{k: v for k, v in r.items() if k != "registered_windows"} for r in resolved]}
    return report, record


def main():
    data = load()
    head = (HERE / "l1map.rs").read_text().split(MARKER)[0]
    assert head.rstrip(chr(10)) == FOUNDATION.read_text().rstrip(chr(10)), "l1map.rs prefix differs from l1_map.rs"
    import_rows, reg = imports(data)
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    by_start = {}
    for w in reg.values():
        if w.get("target") == "node115":
            by_start.setdefault(w["start"], []).append(w)
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        built = build(tmp)
    build_cmd = [["rustc", "+1.95.0", *BRIDGE, "bridge.rs", "-o", "libbridge.rlib"],
                 ["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                  "candidate.rs", "-o", "down.so", *LINK]]
    reports, recs = [], []
    for name, spec in LAYOUTS.items():
        assert built[name][4] == [spec.get("binding", "t")], (name, built[name][4])
        for start in spec["targets"]:
            label = "L1Map<" + spec["key"] + ", " + spec["value"] + ">::entry (" + name + ")"
            rep, rec = compare(data, fdes, by_start, built[name], start, "source-" + name + ".hex", label)
            reports.append(rep)
            recs.append(rec)
    for name, pattern, start in CALLEES:
        entry_start = LAYOUTS[name]["targets"][0]
        entry_rep = next(r for r in reports if r["fde"][0] == hex(entry_start))
        sym = built[(name, pattern)][0]
        assert {r["resolved_va"] for r in entry_rep["relocations"] if r["symbol"] == sym} == {hex(start)}, sym
        label = "callee " + sym + " of " + hex(entry_start)
        rep, rec = compare(data, fdes, by_start, built[(name, pattern)], start, "source-" + hex(start)[2:] + ".hex", label)
        reports.append(rep)
        recs.append(rec)
    for rec in recs:
        rec["build"] = build_cmd
        rec["candidate_sha256"] = hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest()
        rec["upstream_sha256"] = hashlib.sha256((HERE / "bridge.rs").read_bytes()).hexdigest()
        rec["module_sha256"] = hashlib.sha256((HERE / "l1map.rs").read_bytes()).hexdigest()
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
               "records": recs}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + chr(10))
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234) == records, "records.json is stale"
    print(json.dumps({"rustc": ver, "build": build_cmd, "imports": import_rows, "functions": reports,
                      "total_bytes": sum(r["length"] for r in reports)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
