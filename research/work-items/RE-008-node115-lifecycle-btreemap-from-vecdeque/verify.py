"""Static verifier for RE-008 node #115 BTreeMap<K, V>::from_iter(VecDeque<(K, V)>) at 0x387d5c0.

Authenticates the #115 ELF, checks the binary anchors in README.md (FDE, sole rel32 caller, GOT slots and
registered destination windows), builds bridge.rs (rlib) and candidate.rs (cdylib, ThinLTO, 16 codegen
units, save-temps) with rustc 1.95.0, compares the post-ThinLTO object section of the from_iter monomorph
with the target FDE outside relocation fields, resolves every relocation in the #115 body and compares the
LSDA. It also builds control-single-crate.rs (same types, no upstream crate) as a recorded negative control.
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
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
BRIDGE = [*BASE, "--crate-type=rlib", "--crate-name=bridge"]
FLAGS = [*BASE, "--crate-type=cdylib", "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
START, END = 0x387D5C0, 0x387D75B
CALLERS = {0x3C3EDDF: (0x3C3D480, 0x3C3F412)}
TARGETS = [
    (lambda s: "SpecFromIter" in s, 0x3DB7F00),
    (lambda s: "btree6append" in s, 0x35525A0),
    (lambda s: "insertion_sort_shift_left" in s, 0x436D110),
    (lambda s: s == "_rjem_malloc", 0x64DF480),
    (lambda s: s == "_rjem_sdallocx", 0x64DF4A0),
    (lambda s: s.endswith("handle_alloc_error"), 0x64DF490),
    (lambda s: "driftsort_main" in s, 0x64E9140),
    (lambda s: s == "_Unwind_Resume", 0x63F0A50),
]
DIRECT = {0x35525A0: "node115-rsc-35525a0", 0x436D110: "node115-coll-w12-436d110"}
UNREGISTERED = [0x3DB7F00, 0x36EB580]
GOT = {
    0x64DF480: (0x6355830, "node115-native-w3-tls-0315"),
    0x64DF4A0: (0x635DE30, "node115-native-w3-tls-0320"),
    0x64DF490: (0x141E251, "node115-reserve-failure-141e251"),
    0x64E9140: (0x36EB580, None),
}
SYM = re.compile(r"BTreeMap.*FromIterator.*from_iter")


def _strict_object_pairs_214_2134(pairs):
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
    starts = {w["start"] for w in reg.values()}
    got = {}
    for slot, (dest, wid) in GOT.items():
        r = rows[slot]
        assert r[2] == "R_X86_64_RELATIVE" and int(r[-1], 16) == dest, r
        if wid:
            assert reg[wid]["start"] == dest, wid
        got[hex(slot)] = {"relative": hex(dest), "window": wid, "label": reg[wid]["label"] if wid else None}
    for va, wid in DIRECT.items():
        assert reg[wid]["start"] == va, wid
    registered_now = [hex(va) for va in UNREGISTERED if va in starts]
    drift_callers = rel32_callers(data, 0x36EB580)
    assert drift_callers == [], drift_callers
    stub = data[va_off(data, 0x63F0A50):va_off(data, 0x63F0A50) + 6]
    assert stub[:2] == bytes([0xFF, 0x25])
    slot = 0x63F0A50 + 6 + struct.unpack_from("<i", stub, 2)[0]
    assert rows[slot][2] == "R_X86_64_JUMP_SLOT" and rows[slot][4].split("@")[0] == "_Unwind_Resume", rows[slot]
    lsda_off = va_off(data, fde["lsda"])
    return {
        "fde": [hex(START), hex(END)], "lsda_va": hex(fde["lsda"]), "lsda": call_sites(data, lsda_off),
        "rel32_callers": {hex(k): [hex(x) for x in v] for k, v in sorted(CALLERS.items())},
        "got_slots": got, "unwind_resume_plt": {"stub": "0x63f0a50", "jump_slot": hex(slot)},
        "direct_windows": {hex(k): v for k, v in DIRECT.items()},
        "destinations_unmatched_here": [hex(x) for x in UNREGISTERED],
        "of_which_registered_elsewhere_now": registered_now,
        "driftsort_main_rel32_callers": drift_callers,
    }, body, lsda_off


def objects(tmp, crate):
    found = []
    for obj in sorted(Path(tmp).glob("*." + crate + ".*.rcgu.o")):
        heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
        for l in heads.splitlines():
            parts = l.split()
            if re.match(r"\s*\d+ ", l) and SYM.search(parts[1]) and "closure" not in parts[1]:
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


def defines_driftsort(tmp, crate):
    out = []
    for obj in sorted(Path(tmp).glob("*." + crate + ".*.rcgu.o")):
        syms = subprocess.run(["nm", str(obj)], capture_output=True, text=True, check=True).stdout
        out += [l.split()[-1] for l in syms.splitlines() if "driftsort_main" in l and l.split()[-2] in "tTwW"]
    return out


def build(tmp):
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    subprocess.run(["rustc", "+1.95.0", *BRIDGE, str(HERE / "bridge.rs"), "-o", "libbridge.rlib"],
                   cwd=tmp, check=True, capture_output=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                    str(HERE / "candidate.rs"), "-o", "lib.so"], cwd=tmp, check=True, capture_output=True)
    found = objects(tmp, "down")
    assert len(found) == 2 and found[0][0] == found[1][0], found
    obj = found[0][0]
    text = next(s for o, s in found if s.startswith(".text."))
    lsda = next(s for o, s in found if s.startswith(".gcc_except_table."))
    lrel = subprocess.run(["objdump", "-r", "-j", lsda, str(obj)], capture_output=True, text=True, check=True).stdout
    assert "R_X86_64" not in lrel, lrel
    local_drift = defines_driftsort(tmp, "down")
    assert local_drift == [], local_drift
    return ver, text, section(tmp, obj, text), relocs(obj, text), section(tmp, obj, lsda)


def control(tmp, body):
    cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-name=ctl"]
    subprocess.run([*cmd, str(HERE / "control-single-crate.rs"), "-o", "ctl.so"], cwd=tmp, check=True, capture_output=True)
    found = objects(tmp, "ctl")
    obj = found[0][0]
    text = next(s for o, s in found if s.startswith(".text."))
    code, rels = section(tmp, obj, text), relocs(obj, text)
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    n = min(len(code), len(body))
    diffs = [i for i in range(n) if code[i] != body[i] and i not in mask]
    drift = [r for r in rels if "driftsort_main" in r["symbol"]]
    return {"build": [*cmd, "control-single-crate.rs", "-o", "ctl.so"], "length": len(code),
            "nonreloc_diffs_over_common_prefix": len(diffs), "first_diff": hex(diffs[0]) if diffs else None,
            "driftsort_call_relocation_kinds": [r["kind"] for r in drift],
            "driftsort_main_defined_in_crate": bool(defines_driftsort(tmp, "ctl"))}


def main():
    data = load()
    anc, body, lsda_off = anchors(data)
    with tempfile.TemporaryDirectory() as tmp:
        ver, sym, code, rels, lsda_src = build(tmp)
        ctl = control(tmp, body)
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
    build_cmd = [["rustc", "+1.95.0", *BRIDGE, "bridge.rs", "-o", "libbridge.rlib"],
                 ["rustc", "+1.95.0", *FLAGS, "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
                  "candidate.rs", "-o", "lib.so"]]
    report = {
        "rustc": ver, "build": build_cmd, "source_symbol": sym,
        "target_body_sha256": hashlib.sha256(body).hexdigest(), "source_body_sha256": hashlib.sha256(code).hexdigest(),
        "length": len(code), "relocation_fields": len(rels), "nonreloc_diffs": len(diffs),
        "raw_equal_bytes": sum(code[i] == body[i] for i in range(len(code))), "anchors": anc,
        "relocations": resolved, "lsda_bytes": len(lsda_src), "lsda_equal": lsda_src == lsda_target,
        "lsda_source_decoded": call_sites(lsda_src, 0), "downstream_defines_driftsort_main": False,
        "negative_control_single_crate": ctl,
    }
    assert not diffs and report["lsda_equal"], report
    assert ctl["nonreloc_diffs_over_common_prefix"] > 0, ctl
    record = {"start": START, "end": END, "file_offset": va_off(data, START), "source_offset": 0,
              "symbol": sym, "candidate": "candidate.rs", "upstream": "bridge.rs", "build": build_cmd,
              "candidate_sha256": hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest(),
              "upstream_sha256": hashlib.sha256((HERE / "bridge.rs").read_bytes()).hexdigest(),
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
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134) == records, "records.json is stale"
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
