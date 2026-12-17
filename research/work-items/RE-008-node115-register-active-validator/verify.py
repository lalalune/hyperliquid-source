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
CANDIDATES = ["candidate_a_nested", "candidate_b_split_into_mut", "candidate_g_merged_into_mut"]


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
        for l in rels.splitlines():
            m = re.match(r"([0-9a-f]{16}) R_X86_64_(PC32|PLT32|GOTPCREL)\b", l)
            if m:
                mask.update(range(int(m.group(1), 16), int(m.group(1), 16) + 4))
        res[name] = (code, sorted(mask))
    return ver, res


def main():
    data = load()
    anc, body = anchors(data)
    with tempfile.TemporaryDirectory() as tmp:
        ver, res = compile_candidates(tmp)
    rows = []
    for name, (code, mask) in res.items():
        n = min(len(code), len(body))
        diffs = [i for i in range(n) if code[i] != body[i] and i not in mask]
        prefix = next((i for i in range(n) if code[i] != body[i] and i not in mask), n)
        rows.append({"candidate": name, "source_length": len(code), "target_length": len(body),
                     "extent_equal": len(code) == len(body), "aligned_nonreloc_diffs": len(diffs),
                     "equal_prefix_bytes": prefix, "source_sha256": hashlib.sha256(code).hexdigest()})
    report = {"rustc": ver, "target_body_sha256": hashlib.sha256(body).hexdigest(), "anchors": anc, "candidates": rows,
              "byte_match": any(r["extent_equal"] and r["aligned_nonreloc_diffs"] == 0 for r in rows)}
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
