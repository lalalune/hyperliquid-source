#!/usr/bin/env python3
"""Compare the Rust bodies of this packet with node #115 functions.

specs.json lists every target function, the compiled symbol and the attribution.

  --generate DEPS_DIR  write bodies.bin and windows.json from the objects in DEPS_DIR
  --verify             check the committed files against node #115 (default)
  --rebuild            also build the harness offline and require the same bodies
  --operands           print what every masked field refers to on both sides
"""
import argparse
import bisect
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
REL = HERE.relative_to(ROOT).as_posix()
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPECS = json.loads((HERE / "specs.json").read_text(encoding="utf-8"))
PREFIX = SPECS["prefix"]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if sha(self.data) != TARGET_SHA256:
            raise ValueError("target SHA-256 mismatch")
        self.sections = list(sections(self.data))
        self.text = next(s for s in self.sections if s["name"] == ".text")
        _, fdes, _ = fde_extents(self.data)
        self.ends = dict((f["start"], f["end"]) for f in fdes if f["section"] == ".text")

    def body(self, start, end):
        at = self.text["offset"] + start - self.text["address"]
        return self.data[at:at + end - start]

    def read(self, address, size):
        for s in self.sections:
            if s["name"] not in ("", ".bss", ".tbss") and s["address"] and s["address"] <= address < s["address"] + s["size"]:
                at = s["offset"] + address - s["address"]
                return s["name"], self.data[at:at + size]
        return "?", b""

    def relative(self):
        """Addends of the relative relocations, by slot address."""
        table = next(s for s in self.sections if s["name"] == ".rela.dyn")
        raw = self.data[table["offset"]:table["offset"] + table["size"]]
        return dict((o, a) for o, i, a in struct.iter_unpack("<QQq", raw) if i & 0xFFFFFFFF == 8)


def parse_obj_funcs(obj_path: Path):
    data = obj_path.read_bytes()
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return []
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shnum == 0xffff:
        return []
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from('<IIQQQQIIQQ', data, off)
        shdrs.append({
            'idx': i, 'name_off': sh[0], 'type': sh[1], 'flags': sh[2],
            'addr': sh[3], 'offset': sh[4], 'size': sh[5],
            'link': sh[6], 'info': sh[7], 'align': sh[8], 'entsize': sh[9],
        })
    symtab = next((s for s in shdrs if s['type'] == 2), None)
    if not symtab:
        return []
    symstr = data[shdrs[symtab['link']]['offset']:shdrs[symtab['link']]['offset'] + shdrs[symtab['link']]['size']]
    sym_rows = {}
    for i in range(symtab['size'] // 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            '<IBBHQQ', data, symtab['offset'] + i * 24)
        nm = symstr[st_name:symstr.index(b'\x00', st_name)].decode('utf-8', 'replace') if st_name < len(symstr) else ''
        sym_rows[i] = (nm, st_info & 0xf, st_shndx, st_value, st_size)
    relas = {}
    for s in shdrs:
        if s['type'] == 4:
            rows = []
            for j in range(s['size'] // 24):
                r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, s['offset'] + j * 24)
                name, _, shndx, _, _ = sym_rows.get(r_info >> 32, ('', 0, 0, 0, 0))
                if not name and 0 < shndx < len(shdrs):
                    so = shdrs[e_shstrndx]['offset'] + shdrs[shndx]['name_off']
                    name = data[so:data.index(0, so)].decode()
                rows.append({
                    'symbol': name,
                    'offset': r_offset,
                    'kind': r_info & 0xffffffff,
                    'addend': r_addend,
                    'width': 4,
                })
            relas[s['info']] = rows
    funcs = []
    for _i, (nm, stype, shndx, val, sz) in sym_rows.items():
        if stype != 2 or sz == 0 or shndx >= len(shdrs):
            continue
        sec = shdrs[shndx]
        if not (sec['flags'] & 4):
            continue
        body = data[sec['offset'] + val:sec['offset'] + val + sz]
        frelas = sorted(
            [
                {'offset': r['offset'] - val, 'kind': r['kind'], 'addend': r['addend'], 'width': 4, 'symbol': r['symbol']}
                for r in relas.get(shndx, [])
                if val <= r['offset'] < val + sz
            ],
            key=lambda x: x['offset'],
        )
        funcs.append({
            'obj': obj_path.name,
            'symbol': nm,
            'size': sz,
            'body': body,
            'relocations': frelas,
        })
    return funcs


def compiled(deps):
    funcs = []
    for obj in sorted(Path(deps).glob(SPECS.get("objects", SPECS["bin"] + "-*.o"))):
        funcs.extend(parse_obj_funcs(obj))
    if not funcs:
        raise ValueError(f"no objects in {deps}")
    return funcs


def others():
    """Registered node #115 windows of other packets."""
    return sorted((w["start"], w["end"]) for w in load_registry(ROOT, "research/byte-windows.json")["windows"]
                  if w.get("target") == "node115" and not w["id"].startswith(PREFIX))


def overlaps(taken, start, end):
    i = bisect.bisect_right(taken, (start, float("inf")))
    return (i > 0 and taken[i - 1][1] > start) or (i < len(taken) and taken[i][0] < end)


def generate(deps):
    target, taken, funcs = Target(), others(), compiled(deps)
    bodies, offsets, windows, relocations = bytearray(), dict(), [], []
    for row in sorted(SPECS["windows"], key=lambda r: int(r["start"], 16)):
        start = int(row["start"], 16)
        end = target.ends[start]
        if overlaps(taken, start, end):
            raise ValueError(f"{start:#x} overlaps another window")
        want = target.body(start, end)
        for f in funcs:
            if f["size"] == len(want) and all(p in f["symbol"] for p in row["symbol"]):
                if compare(f["body"], want, f["relocations"])["relocation_qualified"]:
                    break
        else:
            raise ValueError(f"no match for {start:#x}")
        digest = sha(f["body"])
        if digest not in offsets:
            offsets[digest] = len(bodies)
            bodies += f["body"]
        window = dict(
            id=f"{PREFIX}{start:x}", label=f"{row['label']} ({start:#x})", component=row["component"],
            target="node115", start=start, end=end, target_body_sha256=sha(want),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=offsets[digest], body_sha256=digest),
            source_kind="independent Rust rebuild",
            boundary_basis="Complete .eh_frame .text FDE; whole compiled function of the same length (rustc 1.95.0, thin LTO)",
            evidence=f"{REL}/windows.json",
            relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", len(windows)]))
        if row["dependency"]:
            window["dependency"] = row["dependency"]
        windows.append(window)
        relocations.append(f["relocations"])
    (HERE / "bodies.bin").write_bytes(bodies)
    doc = dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256, bodies_sha256=sha(bytes(bodies)),
               windows=windows, relocations=relocations)
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")


def load():
    return json.loads((HERE / "windows.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()


def verify(doc=None, bodies=None, quiet=False):
    if doc is None:
        doc, bodies = load()
    if sha(bodies) != doc["bodies_sha256"]:
        raise ValueError("bodies.bin digest mismatch")
    target, taken = Target(), others()
    specs = dict((int(r["start"], 16), r) for r in SPECS["windows"])
    if [w["start"] for w in doc["windows"]] != sorted(specs):
        raise ValueError("windows differ from specs.json")
    totals = [0, 0, 0]
    if len(doc["windows"]) != len(doc["relocations"]):
        raise ValueError("relocation table count differs")
    for index, window in enumerate(doc["windows"]):
        start, end = window["start"], window["end"]
        ref = window["relocations"]
        if ref["path"] != f"{REL}/windows.json" or ref["pointer"] != ["relocations", index]:
            raise ValueError(f"wrong relocation table at {start:#x}")
        rows = doc["relocations"][index]
        spec = specs[start]
        tag = window.get("dependency")
        if window["component"] != spec["component"] or tag != spec["dependency"]:
            raise ValueError(f"attribution differs at {start:#x}")
        if target.ends.get(start) != end or overlaps(taken, start, end):
            raise ValueError(f"bad extent at {start:#x}")
        want = target.body(start, end)
        at = window["source"]["offset"]
        have = bodies[at:at + end - start]
        if sha(want) != window["target_body_sha256"] or sha(have) != window["source"]["body_sha256"]:
            raise ValueError(f"digest mismatch at {start:#x}")
        result = compare(have, want, rows)
        if not result["relocation_qualified"]:
            raise ValueError(f"difference outside relocations at {start:#x}")
        size, equal = result["bytes"], result["raw_equal_bytes"]
        totals = [totals[0] + 1, totals[1] + size, totals[2] + equal]
        if not quiet:
            owner = window["component"] + (f" [{tag}]" if tag else "")
            print(f"{start:#x} {size:5} B raw-equal {equal:5} relocations {len(rows):3} {owner}: {spec['label']}")
    if not quiet:
        print("functions %d, bytes %d, raw-equal %d, differences outside relocation fields 0" % tuple(totals))
    return tuple(totals)


def operands():
    doc, _ = load()
    target = Target()
    slots = target.relative()
    for window, rows in zip(doc["windows"], doc["relocations"]):
        start = window["start"]
        print(f"{start:#x}")
        body = target.body(start, window["end"])
        for row in rows:
            at = row["offset"]
            address = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
            section, data = target.read(address, 24)
            if address in target.ends:
                text = f"function of {target.ends[address] - address} B"
            elif address in slots:
                text = f"{section} -> {slots[address]:#x}"
            else:
                text = f"{section} {data!r}"
            print(f"  +{at:#x} {row['symbol'][:90]} | {address:#x} {text}")


def literals(deps):
    spec = importlib.util.spec_from_file_location("re010", ROOT / "research/work-items/RE-010-alt-action-serializers/rebuild.py")
    re010 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(re010)
    re010.CRATE = SPECS["crate"]
    functions = []
    for obj in sorted(Path(deps).glob(SPECS.get("objects", SPECS["bin"] + "-*.o"))):
        functions += re010.read_object(obj)[0]
    accepted = re010.search(re010.Image((ROOT / "artifacts/node/115/hl-node").read_bytes()), functions)
    for row in SPECS["windows"]:
        start = int(row["start"], 16)
        if start not in accepted:
            raise ValueError("literal check rejects " + hex(start))
        (name, _, _), basis = accepted[start]
        if not all(p in name for p in row["symbol"]):
            raise ValueError("literal check gives another function at " + hex(start) + ": " + name)
        how = basis if isinstance(basis, str) else "called from accepted " + hex(basis)
        print(hex(start), "literal check:", how + ";", re010.short(name)[-100:])


def rebuild():
    doc, _ = load()
    with tempfile.TemporaryDirectory(prefix="revm-probe-rebuild-") as build:
        env = dict(os.environ, CARGO_TARGET_DIR=build, RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--target", "x86_64-unknown-linux-gnu", "--offline",
                        "--locked", "--manifest-path", str(HERE / "harness/Cargo.toml")] + SPECS.get("cargo_args", []),
                       check=True, env=env)
        have = set(sha(f["body"]) for f in compiled(Path(build) / "x86_64-unknown-linux-gnu/release/deps"))
        if SPECS.get("crate"):
            literals(Path(build) / "x86_64-unknown-linux-gnu/release/deps")
    missing = [w["id"] for w in doc["windows"] if w["source"]["body_sha256"] not in have]
    if missing:
        raise ValueError(f"not reproduced: {missing}")
    print(f"clean rebuild gives all {len(doc['windows'])} bodies")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path)
    for flag in ("--verify", "--rebuild", "--operands"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    if args.operands:
        operands()
    else:
        verify()
    if args.rebuild:
        rebuild()


if __name__ == "__main__":
    main()
