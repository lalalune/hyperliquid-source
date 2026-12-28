#!/usr/bin/env python3
"""Static node #115 token name check verification. The node is never executed."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start):
    override = os.environ.get("HL_REPO_ROOT")
    for p in ([Path(override)] if override else []) + [start, *start.parents]:
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

WORK_ITEM = "RE-010-node115-token-name-4308890"
CRATE = "token_name_4308890"
FUNC_NEEDLE = "10check_name"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, FILE_OFFSET = 0x4308890, 0x4308AAF, 0x4307890
SIZE = END - START
CIE_VA = 0xCA6ED8
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
TARGET_BODY_SHA256 = "d91a14e23a6520a29df3028f79bd0a0070eff955535bfa79a91e15efa334ae74"
COMPILED_BODY_SHA256 = "1792da264f8b536fb7be36c290a0ee41710780225312d6f2c39c2ce5528f843e"
FDE_INDEX, FDE_VA = 76746, 0xE98530

# The node reaches the function only through this GOT slot.
SLOT = 0x64E4E58
SLOT_CALLS = [0x25D5BD1, 0x285C399, 0x2913914, 0x2BFA155, 0x2C56E78, 0x50A5019, 0x50A5449,
              0x50BB8B1, 0x50D36F4, 0x50D4104, 0x54DDD35, 0x54DE835, 0x55CB7C8, 0x55CBAA8]

# Field offset, role, RELA type, instruction prefix, address, final target.
LOCATION, PANIC_SLOT, PANIC = 0x6483978, 0x64DF520, 0x1681DA0
SITES = [
    (0x215, "location", 2, b"\x48\x8d\x3d", LOCATION, LOCATION),
    (0x21B, "overflow_panic", 9, b"\xff\x15", PANIC_SLOT, PANIC),
]
SYMBOLS = {"location": ".data.rel.ro..Lanon", "overflow_panic": "panic_const_add_overflow"}
PANIC_LOCATION = [
    "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs",
    120, 17]
PANIC_TEXT = b"attempt to add with overflow"

CFA = [
    "DW_CFA_advance_loc: 1", "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 2", "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 1", "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_offset: r3 (rbx) at cfa-32", "DW_CFA_offset: r14 (r14) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 522", "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2", "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 1", "DW_CFA_def_cfa_offset: 8",
    "DW_CFA_advance_loc: 1", "DW_CFA_def_cfa_offset: 32",
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def format_hex(data):
    h = data.hex()
    return "\n".join(h[i:i + 32] for i in range(0, len(h), 32)) + "\n"


def read_body_hex(path):
    return bytes.fromhex(path.read_text(encoding="utf-8"))


def portable_symbol(name):
    if name.startswith(".data.rel.ro..Lanon."):
        return ".data.rel.ro..Lanon"
    return re.sub(r"17h[0-9a-f]{16}E$", "17hHASHE", name)


def resolve_target_binary():
    for p in (ROOT / TARGET_REL, Path(os.environ.get("HL_NODE_115_BIN") or "/nonexistent")):
        if p.is_file() and p.stat().st_size > 1024:
            return p
    return None


def cfa_blocks(elf, pc):
    out = subprocess.check_output(["readelf", "-wf", str(elf)], text=True)
    found, ops = [], None
    for line in [*out.splitlines(), ""]:
        s = line.strip()
        if "FDE cie=" in line:
            ops = [] if pc in line else None
            if ops is not None:
                found.append(ops)
        elif not s:
            ops = None
        elif ops is not None and not s.startswith("DW_CFA_nop"):
            ops.append(re.sub(r" to [0-9a-f]+$", "", s))
    return found


class Obj:
    """Minimal ELF64 relocatable object reader."""

    def __init__(self, path):
        d = self.data = path.read_bytes()
        require(d[:6] == b"\x7fELF\x02\x01", "ELF64 object")
        shoff = struct.unpack_from("<Q", d, 40)[0]
        size, count, names = struct.unpack_from("<HHH", d, 58)
        self.secs = [list(struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * size)) for i in range(count)]
        strings = self.body(names)
        self.names = [strings[s[0]:strings.index(b"\0", s[0])].decode() for s in self.secs]
        tab = next(i for i, s in enumerate(self.secs) if s[1] == 2)
        strs, raw = self.body(self.secs[tab][6]), self.body(tab)
        self.syms = []
        for i in range(0, len(raw), 24):
            n, info, _, shndx, value, sz = struct.unpack_from("<IBBHQQ", raw, i)
            self.syms.append((strs[n:strs.index(b"\0", n)].decode(), info & 15, shndx, value, sz))

    def body(self, i):
        return self.data[self.secs[i][4]:self.secs[i][4] + self.secs[i][5]]

    def relocs(self, i):
        out = []
        for j, s in enumerate(self.secs):
            if s[1] == 4 and s[7] == i:
                for off, info, add in struct.iter_unpack("<QQq", self.body(j)):
                    name, _, shndx, value, _ = self.syms[info >> 32]
                    if not name and shndx < len(self.names):
                        name = self.names[shndx]
                    out.append((off, info & 0xFFFFFFFF, add, name, shndx, value))
        return sorted(out)


def object_location(obj, reloc):
    """Decode the core::panic::Location the object passes to the overflow panic."""
    _, _, add, _, shndx, value = reloc
    require(value + add + 4 == 0, "location section offset")
    data, inner = obj.body(shndx), obj.relocs(shndx)
    require(len(data) == 24 and [r[:2] for r in inner] == [(0, 1)], "location layout")
    size, line, col = struct.unpack_from("<QII", data, 8)
    text = obj.body(inner[0][4])[inner[0][5] + inner[0][2]:][:size]
    return [text.decode(), line, col]


def rebuild_from_source():
    env = os.environ.copy()
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
    require(subprocess.check_output(["rustc", "-V"], text=True).strip() == TOOLCHAIN, "require " + TOOLCHAIN)
    root = Path(env.get("CARGO_TARGET_DIR", HERE / "harness/target")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as td:
        env["CARGO_TARGET_DIR"] = td
        subprocess.run(["cargo", "build", "-j", "1", "--release", "--offline", "--locked",
                        "--manifest-path", str(HERE / "harness/Cargo.toml")],
                       env=env, check=True, capture_output=True)
        found = []
        for path in Path(td).glob(f"release/deps/{CRATE}*.rcgu.o"):
            obj = Obj(path)
            for i, name in enumerate(obj.names):
                if not (name.startswith(".text.") and FUNC_NEEDLE in name):
                    continue
                funcs = [s for s in obj.syms if s[1] == 2 and s[2] == i]
                body, raw = obj.body(i), obj.relocs(i)
                require(len(funcs) == 1 and funcs[0][3:] == (0, len(body)), "one complete STT_FUNC")
                blocks = cfa_blocks(path, f"pc={0:016x}..{len(body):016x}")
                require(len(blocks) == 1, "one object FDE")
                rows = [{"offset": r[0], "width": 4, "kind": r[1], "addend": r[2],
                         "symbol": portable_symbol(r[3])} for r in raw]
                lsda = any(n.startswith(".gcc_except_table") and FUNC_NEEDLE in n for n in obj.names)
                found.append({"symbol": funcs[0][0], "src": body, "rows": rows, "lsda": lsda,
                              "cfa": blocks[0], "location": object_location(obj, raw[0])})
        require(len(found) == 1, "expected one complete function")
        return found[0]


def audit(s, digests=True):
    """Check one state. With digests off, only the structural checks can reject."""
    body, src, rows = s["body"], s["src"], s["rows"]
    require(len(src) == len(body) == SIZE, "extent")
    require(s["cfa"] == CFA and s["target_cfa"] == CFA, "CFA")
    require(s["lsda"] is False, "LSDA")
    require(s["location"] == PANIC_LOCATION and s["target_location"] == PANIC_LOCATION, "panic location")
    require(len(rows) == len(SITES), "relocation count")
    for row, (off, role, kind, op, address, final) in zip(rows, SITES):
        require((row["offset"], row["kind"], row["width"], row["addend"]) == (off, kind, 4, -4), "relocation")
        require(row["symbol"].endswith(SYMBOLS[role]), "relocation symbol")
        require(src[off:off + 4] == bytes(4), "unrelocated field")
        require(body[off - len(op):off] == src[off - len(op):off] == op, "instruction prefix")
        require(START + off + 4 + struct.unpack_from("<i", body, off)[0] == address, "displacement")
        if address != final:
            require(s["slots"].get(address) == final and final in s["starts"], "GOT target")
    result = compare(src, body, rows)
    require(result["relocation_qualified"] and not result["non_relocation_difference_offsets"],
            "non-relocation mismatch")
    if digests:
        require(sha(src) == COMPILED_BODY_SHA256 and sha(body) == TARGET_BODY_SHA256, "body digest")
    return result


def negatives(state):
    """Every control must be rejected without help from the body digests."""
    count = 0

    def reject(**change):
        nonlocal count
        try:
            audit({**state, **change}, digests=False)
        except ValueError:
            count += 1
            return
        raise AssertionError(f"accepted {list(change)}")

    for key in ("body", "src"):
        for i in range(SIZE):
            for mask in (0x01, 0x80):
                bad = bytearray(state[key])
                bad[i] ^= mask
                reject(**{key: bytes(bad)})
        reject(**{key: state[key][:-1]})
        reject(**{key: state[key] + b"\xcc"})
    rows = state["rows"]
    for i, row in enumerate(rows):
        reject(rows=rows[:i] + rows[i + 1:])
        for field in ("offset", "kind", "width", "addend", "symbol"):
            bad = {**row, field: "unexpected" if field == "symbol" else row[field] + 1}
            reject(rows=[*rows[:i], bad, *rows[i + 1:]])
    reject(rows=rows[::-1])
    for key in ("cfa", "target_cfa"):
        for i in range(len(CFA)):
            reject(**{key: CFA[:i] + CFA[i + 1:]})
    for key in ("location", "target_location"):
        for i, bad in enumerate(("other.rs", 121, 18)):
            reject(**{key: [*PANIC_LOCATION[:i], bad, *PANIC_LOCATION[i + 1:]]})
    reject(lsda=True)
    reject(slots={})
    reject(slots={PANIC_SLOT: PANIC + 1})
    reject(starts=state["starts"] - {PANIC})
    return count


def live_state():
    path = resolve_target_binary()
    require(path is not None, "missing node #115 ELF")
    data = path.read_bytes()
    require(sha(data) == TARGET_SHA256, "ELF digest")
    raw = sections(data)
    secs = raw if isinstance(raw, dict) else {s["name"]: s for s in raw}

    def at(va, size):
        for s in secs.values():
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                return data[s["offset"] + va - s["address"]:][:size]
        raise ValueError(f"unmapped {va:#x}")

    text = secs[".text"]
    require(text["offset"] + START - text["address"] == FILE_OFFSET, "mapping")
    fdes = fde_extents(data)[1]
    index = next(i for i, f in enumerate(fdes) if f["start"] == START)
    f = fdes[index]
    require((index, f["end"], f["fde"], f["cie"], f["lsda"]) == (FDE_INDEX, END, FDE_VA, CIE_VA, None), "FDE")

    rela = secs[".rela.dyn"]
    slots = {off: add for off, info, add in struct.iter_unpack(
        "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if info & 0xFFFFFFFF == 8}
    require([a for a, v in slots.items() if v == START] == [SLOT], "address-taken census")

    code, base = data[text["offset"]:text["offset"] + text["size"]], text["address"]
    direct, indirect = [], []
    for op, want, out in ((b"\xe8", START, direct), (b"\xe9", START, direct),
                          (b"\xff\x15", SLOT, indirect), (b"\xff\x25", SLOT, indirect)):
        for m in re.finditer(re.escape(op), code):
            if m.end() + 4 <= len(code) and \
                    base + m.end() + 4 + struct.unpack_from("<i", code, m.end())[0] == want:
                out.append(base + m.start())
    require(direct == [] and indirect == SLOT_CALLS, "call census")

    size, line, col = struct.unpack("<QII", at(LOCATION + 8, 16))
    location = [at(slots[LOCATION], size).decode(), line, col]
    # push rbp; mov rbp, rsp; mov rdx, rdi; lea rdi, [rip+text]; mov esi, len*2+1
    stub = at(PANIC, 19)
    require(stub[:10] == bytes.fromhex("554889e54889fa488d3d") and stub[14] == 0xBE, "panic stub")
    text_va = PANIC + 14 + struct.unpack_from("<i", stub, 10)[0]
    require(struct.unpack_from("<I", stub, 15)[0] == len(PANIC_TEXT) * 2 + 1
            and at(text_va, len(PANIC_TEXT)) == PANIC_TEXT, "panic text")
    blocks = cfa_blocks(path, f"pc={START:016x}..{END:016x}")
    require(len(blocks) == 1, "one target FDE")
    return {"body": data[FILE_OFFSET:FILE_OFFSET + SIZE], "slots": slots,
            "starts": {f["start"] for f in fdes}, "target_cfa": blocks[0], "target_location": location}


def offline_state(saved, src):
    """Replay the recorded operands over the object and rely on the pinned target digest."""
    body = bytearray(src)
    for site in saved["operands"]:
        struct.pack_into("<i", body, site["offset"], site["displacement"])
    return {"body": bytes(body), "slots": {PANIC_SLOT: PANIC}, "starts": {PANIC},
            "target_cfa": saved["target"]["cfa_ops"], "target_location": saved["target"]["panic_location"]}


def verify(mode=None, rebuild=False, controls=False, write=False, quiet=False):
    if mode is None:
        forced = os.environ.get("HL_TOKEN_NAME_OFFLINE") == "1"
        mode = "offline" if forced or not resolve_target_binary() else "live"
    require(not write or (mode == "live" and rebuild), "write needs live rebuild")
    evidence = HERE / "evidence.json"
    saved = None if write else json.loads(evidence.read_text())
    if rebuild:
        built = rebuild_from_source()
    else:
        c = saved["compiled"]
        built = {"symbol": c["symbol"], "src": read_body_hex(HERE / "body.hex"), "rows": c["relocations"],
                 "lsda": c["has_lsda"], "cfa": c["cfa_ops"], "location": c["panic_location"]}
    state = {**built, **(live_state() if mode == "live" else offline_state(saved, built["src"]))}
    result = audit(state)
    record = {
        "work_item": WORK_ITEM, "component": "action-dispatch",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "va_start": hex(START), "va_end": hex(END),
                   "bytes": SIZE, "file_offset": hex(FILE_OFFSET), "fde_index": FDE_INDEX, "fde_va": hex(FDE_VA),
                   "cie_va": hex(CIE_VA), "lsda": None, "body_sha256": sha(state["body"]),
                   "cfa_ops": state["target_cfa"], "panic_location": state["target_location"],
                   "got_slot": hex(SLOT), "got_call_sites": list(map(hex, SLOT_CALLS)), "direct_calls": []},
        "toolchain": TOOLCHAIN,
        "compiled": {"symbol": built["symbol"], "body_path": "body.hex", "bytes": len(built["src"]),
                     "body_sha256": sha(built["src"]), "has_lsda": built["lsda"], "cfa_ops": built["cfa"],
                     "panic_location": built["location"], "forbid_unsafe_code": True, "external_crates": 0,
                     "llvm_args": 0, "relocations": built["rows"]},
        "operands": [{"offset": o, "role": role, "address": hex(a), "resolved_target": hex(b),
                      "displacement": struct.unpack_from("<i", state["body"], o)[0]}
                     for o, role, _, _, a, b in SITES],
        "comparison": result, "registered_in_byte_windows": False,
    }
    rejected = negatives(state) if controls else 0
    if write:
        evidence.write_text(json.dumps(record, indent=2) + "\n")
        (HERE / "body.hex").write_text(format_hex(built["src"]))
    else:
        require(saved == record and read_body_hex(HERE / "body.hex") == built["src"], "evidence mismatch")
    if not quiet:
        print(f"[{mode.upper()}] {WORK_ITEM} {SIZE} B, raw={result['raw_equal_bytes']}/{SIZE}, "
              f"non_reloc={result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']}, "
              f"diffs={result['non_relocation_difference_offsets']}, 1 PC32 + 1 GOTPCREL, "
              f"{len(built['cfa'])} CFA ops, NO-LSDA, rebuild={rebuild}, controls_rejected={rejected}")
    return result, rejected


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    group = ap.add_mutually_exclusive_group()
    for flag in ("live", "offline"):
        group.add_argument("--" + flag, dest="mode", action="store_const", const=flag)
    for flag in ("controls", "rebuild", "write"):
        ap.add_argument("--" + flag, action="store_true")
    opts = ap.parse_args()
    verify(opts.mode, opts.rebuild, opts.controls, opts.write)
