"""Rebuild the #115 consensus nested certificate decision body and compare it.

Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes/rebuild.py
--build runs cargo into work/ and rewrites rebuilt.hex and records.json; without it the
committed excerpt is recompared. No captured binary is executed.
"""
import hashlib, json, os, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x595fd20, 0x596000d
SYMBOL_PART = b"qc_decide2Qc5check"
OUT = ROOT / "work/re008-nested-qc-decision"
KINDS = {2: "PC32", 4: "PLT32", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}


def shdrs(data):
    shoff = struct.unpack_from("=Q", data, 40)[0]
    entsize, count, _ = struct.unpack_from("=HHH", data, 58)
    return [struct.unpack_from("=IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]


def va_bytes(data, va, n):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ != 8 and flags & 2 and addr <= va and va + n <= addr + size:
            return data[off + va - addr:off + va - addr + n]
    raise ValueError("VA outside allocated sections")


def function_and_relocations(data):
    rows = shdrs(data)
    syms = []
    for _, typ, _, _, off, size, link, _, _, _ in rows:
        if typ == 2:
            stroff = rows[link][4]
            for i in range(size // 24):
                st_name, st_info, _, _, value, sz = struct.unpack_from("=IBBHQQ", data, off + 24 * i)
                s = data[stroff + st_name:data.index(b"\0", stroff + st_name)]
                if SYMBOL_PART in s and st_info & 0xf == 2:
                    syms.append((s.decode(), value, sz))
    if len(syms) != 1:
        raise ValueError("Expected one rebuilt function symbol, found %r" % syms)
    sym, va, size = syms[0]
    relocs = []
    for _, typ, _, _, off, rsize, _, info, _, _ in rows:
        if typ == 4 and rows[info][3] <= va < rows[info][3] + rows[info][5]:
            for i in range(rsize // 24):
                r_off, r_info, addend = struct.unpack_from("=QQq", data, off + 24 * i)
                if va <= r_off < va + size:
                    relocs.append({"offset": r_off - va, "width": 4, "type": r_info & 0xffffffff,
                                   "addend": addend})
    relocs.sort(key=lambda r: r["offset"])
    return sym, va, va_bytes(data, va, size), relocs


def target_body():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError("Target identity differs")
    return va_bytes(data, START, END - START)


def build():
    env = {**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
           "RUSTFLAGS": "-C link-arg=-Wl,--emit-relocs", "CARGO_TARGET_DIR": str(OUT)}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml")], check=True, env=env)
    data = (OUT / "release" / "qc-decide").read_bytes()
    sym, va, body, relocs = function_and_relocations(data)
    tgt = target_body()
    cmp = byte_progress.compare(body, tgt, relocs)
    record = {"name": "nested_qc_decision", "start": START, "end": END,
              "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
              "source_symbol": sym, "source_va": va, "source_offset": 0, "source_length": len(body),
              "source_body_sha256": hashlib.sha256(body).hexdigest(),
              "relocations": relocs,
              "relocation_kinds": sorted({KINDS.get(r["type"], str(r["type"])) for r in relocs}),
              "comparison": cmp}
    (HERE / "rebuilt.hex").write_text(body.hex() + "\n", encoding="utf-8")
    version = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    doc = {"target_sha256": TARGET_SHA256, "component": "consensus", "toolchain": version,
           "build": "cargo +1.95.0 build --release --offline --locked; lto=thin, overflow-checks, "
                    "explicit codegen-units=16, tikv-jemallocator 0.6.0 global allocator, "
                    "-Wl,--emit-relocs link argument (link-time only)",
           "records": [record]}
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def check():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding="utf-8"))
    rec = doc["records"][0]
    tgt = target_body()
    assert hashlib.sha256(body).hexdigest() == rec["source_body_sha256"]
    assert hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"]
    cmp = byte_progress.compare(body, tgt, rec["relocations"])
    assert cmp == rec["comparison"], "comparison drifted"
    masked = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + 4)}
    k = next(i for i in range(len(body)) if i not in masked and body[i] == tgt[i])
    bad = bytearray(body)
    bad[k] ^= 0xff
    worse = byte_progress.compare(bytes(bad), tgt, rec["relocations"])
    assert worse["equal_non_relocation_bytes"] == cmp["equal_non_relocation_bytes"] - 1
    try:
        byte_progress.compare(body[:-1], tgt, rec["relocations"])
    except ValueError:
        pass
    else:
        raise AssertionError("truncated body accepted")
    return cmp


if __name__ == "__main__":
    if "--build" in sys.argv:
        build()
    c = check()
    print(json.dumps({k: v for k, v in c.items() if "offsets" not in k}))
    print("non-relocation differences at", c["non_relocation_difference_offsets"])
