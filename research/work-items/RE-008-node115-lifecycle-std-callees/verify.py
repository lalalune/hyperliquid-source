"""Static verifier for node 115 std call targets (two VecDeque::remove monomorphs, two drop glues) called from c_staking_validator_lifecycle.

Authenticates the ELF, checks FDE extents and the caller edges, compiles candidate.rs with rustc 1.95.0
(--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj), compares each
object section with the target body outside 4-byte relocation fields, and resolves every relocation
field in the target body to the recorded address. --write regenerates source-*.hex and records.json.
No captured binary is executed.
"""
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
FLAGS = ["--edition=2021", "--crate-type=rlib", "--crate-name=re008_lifecycle_std_callees",
         "-C", "opt-level=3", "-C", "overflow-checks=yes", "--emit=obj"]
KINDS = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
CALLER = (0x3C3D480, 0x3C3F412)
WINDOWS = [
    {"symbol": "remove_row48", "start": 0x4562190, "end": 0x456226A, "niche": (0x2C, 1, 2),
     "relocs": [("wrap_copy", 0x4575F60)], "hex": "source-4562190.hex"},
    {"symbol": "remove_row112", "start": 0x4562050, "end": 0x4562184, "niche": (0x18, 8, 0x8000000000000000),
     "relocs": [("wrap_copy", 0x4577CE0)], "hex": "source-4562050.hex"},
    {"symbol": "drop_in_place$LT$re008_lifecycle_std_callees..BufferPair", "start": 0x3D11330, "end": 0x3D11360, "niche": None,
     "relocs": [("_rjem_sdallocx", 0x64DF4A0), ("_rjem_sdallocx", 0x64DF4A0)], "hex": "source-3d11330.hex"},
    {"symbol": "BTreeSet$LT$re008_lifecycle_std_callees..SetKey88", "start": 0x3934A00, "end": 0x3934AE9, "niche": None,
     "relocs": [("dying_next", 0x39089D0), ("dying_next", 0x39089D0), ("_rjem_sdallocx", 0x64DF4A0)],
     "hex": "source-3934a00.hex"},
]
GOT = {0x64DF4A0: 0x635DE30}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def va_off(data, va):
    ph = struct.unpack_from("<Q", data, 0x20)[0]
    for i in range(struct.unpack_from("<H", data, 0x38)[0]):
        p = struct.unpack_from("<IIQQQQQQ", data, ph + i * 56)
        if p[0] == 1 and p[3] <= va < p[3] + p[5]:
            return va - p[3] + p[2]
    raise KeyError(hex(va))


def direct_calls(data, lo, hi):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "--start-address=%d" % lo,
                          "--stop-address=%d" % hi, str(TARGET)], capture_output=True, text=True, check=True).stdout
    calls = {}
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+call\s+([0-9a-f]+) <", line)
        if m:
            calls.setdefault(int(m.group(2), 16), []).append(int(m.group(1), 16))
    return calls


def compile_obj(tmp):
    obj = Path(tmp) / "c.o"
    ver = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str(HERE / "candidate.rs"), "-o", str(obj)], check=True,
                   capture_output=True)
    return ver, obj


def section(obj, tmp, symbol):
    heads = subprocess.run(["objdump", "-h", str(obj)], capture_output=True, text=True, check=True).stdout
    names = [l.split()[1] for l in heads.splitlines() if re.match(r"\s*\d+ ", l) and symbol in l.split()[1]]
    assert len(names) == 1, names
    binp = Path(tmp) / (symbol + ".bin")
    subprocess.run(["objcopy", "-O", "binary", "-j", names[0], str(obj), str(binp)], check=True)
    rels = subprocess.run(["objdump", "-r", "-j", names[0], str(obj)], capture_output=True, text=True,
                          check=True).stdout
    rows = []
    for l in rels.splitlines():
        m = re.match(r"([0-9a-f]{16}) R_X86_64_(\w+)\s+(\S+?)([-+]0x[0-9a-f]+)?$", l.strip())
        if m:
            assert m.group(2) in KINDS, l
            rows.append({"offset": int(m.group(1), 16), "kind": KINDS[m.group(2)], "width": 4,
                         "addend": int(m.group(4) or "0", 16), "symbol": m.group(3)})
    return binp.read_bytes(), rows


def check(data, w, code, rels):
    start, end = w["start"], w["end"]
    body = data[va_off(data, start):va_off(data, end)]
    mask = {o for r in rels for o in range(r["offset"], r["offset"] + 4)}
    diffs = [i for i in range(min(len(code), len(body))) if code[i] != body[i] and i not in mask]
    assert len(code) == len(body) and not diffs, (w["symbol"], len(code), len(body), diffs[:8])
    resolved = []
    for r in rels:
        va = start + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]
        want = sorted({t for tok, t in w["relocs"] if tok in r["symbol"]})
        assert len(want) == 1 and want[0] == va, (r, hex(va))
        resolved.append({**r, "resolved_va": hex(va)})
    assert len(resolved) == len(w["relocs"])
    return body, resolved


def main():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, "target digest mismatch"
    fdes = {r["start"]: r for r in fde_extents(data)[1]}
    caller_calls = direct_calls(data, *CALLER)
    report = {"windows": []}
    records = {"work_item": HERE.name, "target": "artifacts/node/115/hl-node", "target_sha256": SHA,
               "source_sha256": hashlib.sha256((HERE / "candidate.rs").read_bytes()).hexdigest(), "records": []}
    with tempfile.TemporaryDirectory() as tmp:
        ver, obj = compile_obj(tmp)
        records["compiler"] = ver
        records["build"] = ["rustc", "+1.95.0", *FLAGS, "research/work-items/" + HERE.name + "/candidate.rs"]
        for w in WINDOWS:
            fde = fdes[w["start"]]
            assert fde["end"] == w["end"] and fde["lsda"] is None, fde
            assert w["start"] in caller_calls, "not called from c_staking_validator_lifecycle"
            code, rels = section(obj, tmp, w["symbol"])
            body, resolved = check(data, w, code, rels)
            if w["niche"]:
                off, width, value = w["niche"]
                none_store = (b"\x48\xb8" + value.to_bytes(8, "little")) if width == 8 else bytes([0xC6, 0x43, off, value])
                assert none_store in body, "None niche store not found"
            src_hash = hashlib.sha256(code).hexdigest()
            if "--write" in sys.argv:
                (HERE / w["hex"]).write_text(code.hex() + "\n")
            assert (HERE / w["hex"]).read_text().strip() == code.hex(), w["hex"] + " is stale"
            records["records"].append({
                "start": w["start"], "end": w["end"], "fde": fde, "file_offset": va_off(data, w["start"]),
                "source_offset": 0, "symbol": w["symbol"], "source_body_sha256": src_hash,
                "target_body_sha256": hashlib.sha256(body).hexdigest(),
                "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in resolved],
                "resolved_relocations": resolved})
            report["windows"].append({"symbol": w["symbol"], "extent": [hex(w["start"]), hex(w["end"])],
                                      "bytes": len(body), "nonreloc_diffs": 0,
                                      "raw_equal": code == body,
                                      "caller_sites": [hex(x) for x in caller_calls[w["start"]]],
                                      "relocations": [(r["symbol"], r["resolved_va"]) for r in resolved],
                                      "none_niche": {"offset": hex(w["niche"][0]), "value": hex(w["niche"][2])} if w["niche"] else None})
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], capture_output=True, text=True, check=True).stdout
    for slot, dest in GOT.items():
        rows = [l.split() for l in rela.splitlines() if l.lower().startswith("%016x" % slot)]
        assert rows and rows[0][2] == "R_X86_64_RELATIVE" and int(rows[0][-1], 16) == dest, rows
        assert dest in fdes, hex(dest)
    report["got_slots"] = {hex(k): {"relative": hex(v), "fde_end": hex(fdes[v]["end"])} for k, v in GOT.items()}
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + "\n")
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334) == records, "records.json is stale"
    report["rustc"] = ver.splitlines()[0]
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
