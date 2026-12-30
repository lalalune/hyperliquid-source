"""Static verifier for RE-008 node #115 global L1Map<K, V>::entry instances (users outside the l1map module).

Authenticates the #115 ELF, builds candidate.rs (cdylib, ThinLTO, 16 codegen units, save-temps) with rustc 1.95.0;
candidate.rs includes src/node115-base/src/l1_map.rs through #[path] and calls entry from the crate root, so entry
stays global. For each layout it finds the L1Map::entry symbol its users call and compares it with the listed target
FDEs outside relocation fields. Every relocation must resolve consistently (Rust callees to FDE starts, imports to
their GOT slots or PLT stub) and LSDAs must be byte-equal. It also builds control-internal.rs, the same layouts with
users inside a verbatim copy of l1_map.rs (control_l1map.rs, internal entry), as a recorded negative control.
Recorded symbol labels omit the host-dependent ThinLTO `.llvm.<hash>` suffix (see unsuffixed()).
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
MARKER = "// ---- Appended by RE-008-node115-l1map-entry-global-layouts control"
EVIDENCE = "research/work-items/RE-008-node115-l1map-entry-global-layouts/records.json"
FLAGS = ["--edition=2024", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--crate-type=cdylib",
         "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]
LINK = ["-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
LAYOUTS = {
    "g_p20_q4": {"key": "([u8; 20], u64)", "value": "[u64; 4]", "targets": [0x2DB54F0]},
    "g_u32_u8": {"key": "u32", "value": "E3", "targets": [0x3CC7880]},
    "g_u64_q8": {"key": "u64", "value": "W", "targets": [0x3CD25C0]},
    "g_u64_n72": {"key": "u64", "value": "N72", "targets": [0x2DB1860, 0x2DB8200, 0x4DC4C70, 0x4DC8170]},
    "g_u64_n88": {"key": "u64", "value": "N88", "targets": [0x2DB48C0]},
    "g_u64_n40": {"key": "u64", "value": "N40", "targets": [0x3CCEF30, 0x3CD0950]},
    "g_p20_l": {"key": "[u8; 20]", "value": "L1Map<u64, (String, [u64; 8])>", "targets": [0x2DB3010, 0x3CC73D0, 0x4DCD720]},
    "g_i32_q2": {"key": "NonZeroI32", "value": "[u64; 2]", "targets": [0x3CD2DD0, 0x3CD6230]},
    "g_i32_u64": {"key": "NonZeroI32", "value": "u64", "targets": [0x2DBBE70, 0x4DC7560]},
    "g_p20_ss17": {"key": "[u8; 20]", "value": "SS17", "targets": [0x2DB8950, 0x4DCB8B0]},
    "g_p20_ss16": {"key": "[u8; 20]", "value": "SS16", "targets": [0x4DCB0D0]},
    "g_u64_ssov2": {"key": "u64", "value": "SSOV2", "targets": [0x2DB8650, 0x4DCAB10]},
    "g_u64_lb": {"key": "u64", "value": "LB", "targets": [0x4DC6230]},
    "g_u64_mm": {"key": "u64", "value": "MM", "targets": [0x2DBC240]},
    "g_p20_m2": {"key": "[u8; 20]", "value": "M2", "targets": [0x3CCE350]},
    "g_ipp_u64": {"key": "(IpAddr, u16)", "value": "u64", "targets": [0x2DB50F0]},
    "g_ip4_q2": {"key": "Ipv4Addr", "value": "[u64; 2]", "targets": [0x4DCCF20]},
}
IMPORTS = {"_Unwind_Resume": 0x63F0A50, "_rjem_sdallocx": 0x64DF4A0, "memcmp": 0x64DFB50, "_rjem_malloc": 0x64DF480,
           "handle_error": 0x64DF498, "panic_in_cleanup": 0x64DF4C0, "handle_alloc_error": 0x64DF490}
GOT_RELATIVE = {0x64DF4A0: (0x635DE30, "node115-native-w3-tls-0320"), 0x64DF480: (0x6355830, "node115-native-w3-tls-0315"),
                0x64DF498: (0x141E264, "node115-std-141e264"), 0x64DF4C0: (0x1680CAB, "node115-std-1680cab"),
                0x64DF490: (0x141E251, "node115-reserve-failure-141e251")}
# A callee key may name an earlier CALLEES row (layout, pattern) as its caller: a second-level callee.
CALLEES = [("g_p20_q4", r"vec\.\.spec_from_iter", 0x2376CB0), ("g_p20_q4", r"binary_search_by", 0x24C9AA0),
           ("g_p20_q4", r"BTreeMap.*FromIterator.*from_iter", 0x23A99D0), ("g_u32_u8", r"binary_search_by", 0x4553C50),
           ("g_u32_u8", r"BTreeMap.*FromIterator.*from_iter", 0x38921E0),
           ("g_u64_q8", r"BTreeMap.*FromIterator.*from_iter", 0x388E7C0), ("g_u64_q8", r"vec\.\.spec_from_iter", 0x3DB0EA0),
           ("g_i32_q2", r"binary_search_by", 0x4551C20), ("g_i32_q2", r"BTreeMap.*FromIterator.*from_iter", 0x387DF20),
           ("g_i32_q2", r"BTreeMap.*FromIterator.*from_iter", 0x3880090),
           ("g_i32_u64", r"binary_search_by", 0x24C7E50), ("g_i32_u64", r"binary_search_by", 0x57F5390),
           ("g_i32_u64", r"BTreeMap.*FromIterator.*from_iter", 0x23AC100), ("g_i32_u64", r"BTreeMap.*FromIterator.*from_iter", 0x5160660),
           ("g_ipp_u64", r"vec\.\.spec_from_iter", 0x2360440), ("g_ipp_u64", r"binary_search_by", 0x24C9EB0),
           ("g_ipp_u64", r"search_tree", 0x1D662D0), ("g_ipp_u64", r"BTreeMap.*FromIterator.*from_iter", 0x23AD430),
           (("g_ipp_u64", r"binary_search_by"), r"core5slice.*binary_search_by", 0x24B7100)]
BRIDGE = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--crate-type=rlib", "--crate-name=bridge"]
RELATIVE = {}


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def unsuffixed(sym):
    """Drop the ThinLTO promotion suffix `.llvm.<module hash>` from a recorded symbol label.

    The hash names the pre-LTO module, not anything in #115: with identical candidate.rs, bridge.rs, l1_map.rs and
    rustc 1.95.0 (59807616e) it differs between build hosts, so records.json kept it only as host-specific noise.
    Resolution and its consistency check still run on the raw names; compare() also asserts the label maps to one VA.
    """
    return re.sub(r"\.llvm\.\d+$", "", sym)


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


def build(tmp, src):
    subprocess.run(["rustc", "+1.95.0", *BRIDGE, str(HERE / "bridge.rs"), "-o", "libbridge.rlib"],
                   cwd=tmp, check=True, capture_output=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                    str(HERE / src), "-o", "down.so", *LINK], cwd=tmp, check=True, capture_output=True)
    secs = sections(tmp)
    out = {}
    for name in LAYOUTS:
        entries = set()
        for user in ("_a", "_b"):
            (obj,) = secs[".text." + name + user]
            entries |= {r["symbol"] for r in relocs(obj, ".text." + name + user) if re.search(r"L1Map.*5entry", r["symbol"])}
        assert len(entries) == 1, (name, entries)
        out[name] = extract(tmp, secs, entries.pop())
    for name, pattern, _ in (CALLEES if src == "candidate.rs" else []):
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
    resolved, seen, labels = [], {}, {}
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
        name = unsuffixed(r["symbol"])
        assert labels.setdefault(name, va) == va, (hex(start), r, "recorded label would merge two destinations")
        dest = RELATIVE[va] if r["kind"] == 9 and not imp else va
        own = [w["id"] for w in by_start.get(dest, []) if w["evidence"] != EVIDENCE]
        row = {**r, "symbol": name, "resolved_va": hex(va), "registered_windows": own}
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
    report = {"role": label, "fde": [hex(start), hex(end)], "source_symbol": unsuffixed(sym), "source_symbol_binding": bind,
              "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
              "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))),
              "target_body_sha256": hashlib.sha256(body).hexdigest(),
              "source_body_sha256": hashlib.sha256(code).hexdigest(),
              "lsda_va": hex(fde["lsda"]) if fde["lsda"] else None,
              "lsda_bytes": len(lsda_src) if lsda_src is not None else 0, "lsda_equal": lsda_equal,
              "rel32_callers": [hex(c) for c in rel32_callers(data, start)], "relocations": resolved}
    record = {"start": start, "end": end, "file_offset": va_off(data, start), "source_offset": 0, "role": label,
              "symbol": unsuffixed(sym), "candidate": "candidate.rs", "module": "l1map.rs", "source": hexname,
              "source_body_sha256": report["source_body_sha256"], "target_body_sha256": report["target_body_sha256"],
              "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in rels],
              "resolved_relocations": [{k: v for k, v in r.items() if k != "registered_windows"} for r in resolved]}
    return report, record

def control(data, fdes, built):
    out = []
    for name, spec in LAYOUTS.items():
        sym, code, rels, lsda_src, bind = built[name]
        mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
        for start in spec["targets"]:
            body = data[va_off(data, start):va_off(data, fdes[start]["end"])]
            n = min(len(code), len(body))
            diffs = [i for i in range(n) if code[i] != body[i] and i not in mask]
            out.append({"layout": name, "fde": hex(start), "symbol_binding": bind, "length": len(code),
                        "target_length": len(body), "nonreloc_diffs_over_common_prefix": len(diffs),
                        "first_diff": hex(diffs[0]) if diffs else None})
            assert bind == ["t"] and (len(code) != len(body) or diffs), out[-1]
    return out


def main():
    data = load()
    head = (HERE / "control_l1map.rs").read_text().split(MARKER)[0]
    assert head.rstrip(chr(10)) == FOUNDATION.read_text().rstrip(chr(10)), "control_l1map.rs prefix differs"
    assert "../../../src/node115-base/src/l1_map.rs" in (HERE / "candidate.rs").read_text()
    import_rows, reg = imports(data)
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    by_start = {}
    for w in reg.values():
        if w.get("target") == "node115":
            by_start.setdefault(w["start"], []).append(w)
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        built = build(tmp, "candidate.rs")
    with tempfile.TemporaryDirectory() as tmp:
        ctl = control(data, fdes, build(tmp, "control-internal.rs"))
    build_cmd = [["rustc", "+1.95.0", *BRIDGE, "bridge.rs", "-o", "libbridge.rlib"],
                 ["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                  "candidate.rs", "-o", "down.so", *LINK]]
    reports, recs = [], []
    for name, spec in LAYOUTS.items():
        assert built[name][4] == ["T"], (name, built[name][4])
        for start in spec["targets"]:
            label = "L1Map<" + spec["key"] + ", " + spec["value"] + ">::entry (" + name + ", global)"
            rep, rec = compare(data, fdes, by_start, built[name], start, "source-" + name + ".hex", label)
            reports.append(rep)
            recs.append(rec)
    for name, pattern, start in CALLEES:
        sym = unsuffixed(built[(name, pattern)][0])
        parents = LAYOUTS[name]["targets"] if isinstance(name, str) else [s for n, p, s in CALLEES if (n, p) == name]
        callers = [t for t in parents
                   if {r["resolved_va"] for r in next(rp for rp in reports if rp["fde"][0] == hex(t))["relocations"]
                       if r["symbol"] == sym} == {hex(start)}]
        assert callers, (sym, hex(start))
        entry_start = callers[0]
        label = "callee " + sym + " of " + hex(entry_start)
        rep, rec = compare(data, fdes, by_start, built[(name, pattern)], start, "source-" + hex(start)[2:] + ".hex", label)
        reports.append(rep)
        recs.append(rec)
    for rec in recs:
        rec["build"] = build_cmd
        rec["candidate_sha256"] = hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest()
        rec["upstream_sha256"] = hashlib.sha256((HERE / "bridge.rs").read_bytes()).hexdigest()
        rec["module"] = "src/node115-base/src/l1_map.rs"
        rec["module_sha256"] = hashlib.sha256(FOUNDATION.read_bytes()).hexdigest()
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA, "compiler": ver,
               "records": recs}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + chr(10))
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304) == records, "records.json is stale"
    print(json.dumps({"rustc": ver, "build": build_cmd, "imports": import_rows, "functions": reports,
                      "total_bytes": sum(r["length"] for r in reports), "negative_control_internal": ctl}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
