#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x4525b70 (perp price projection) with the node.

This is an unmatched same-extent candidate: the bodies have the same length and differ in
8 bytes outside the relocation fields (store order of the Err(Invalid) copy-out). The
recorded difference offsets are part of the evidence; any other difference fails.

  --build DIR [--generate]  read convert from the save-temps objects in DIR (replay.sh) and
                            check (or with --generate write) bodies.bin and windows.json
  --verify                  check the committed files against node #115 (default)
  --operands                print what every relocation field refers to in node #115
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
REL = HERE.relative_to(ROOT).as_posix()
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = "node115-fp-i3908-p02p-"
START = 0x4525B70
PHRASE = "unmatched same-extent candidate"
LABEL = (PHRASE + ": perp price projection: num/den quote checks, Decimal from f64, perp asset price decimals "
         "(6 - szDecimals) and mode-2 scale to nonzero u64 units; Err(Invalid) copy-out store order differs (0x4525b70)")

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



def built(build):
    funcs = []
    for obj in sorted(Path(build).glob("perp.perp.*.rcgu.o")):
        funcs.extend(f for f in parse_obj_funcs(obj) if f["symbol"] == "convert")
    if len(funcs) != 1:
        raise ValueError(f"expected one convert in {build}, found {len(funcs)}")
    for row in funcs[0]["relocations"]:
        # The ThinLTO promotion suffix depends on the build directory; drop it.
        row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
    return funcs[0]


def others():
    return sorted((w["start"], w["end"]) for w in load_registry(ROOT, "research/byte-windows.json")["windows"]
                  if w.get("target") == "node115" and not w["id"].startswith(PREFIX))


def overlaps(taken, start, end):
    i = bisect.bisect_right(taken, (start, float("inf")))
    return (i > 0 and taken[i - 1][1] > start) or (i < len(taken) and taken[i][0] < end)


def documents(target, func):
    start = START
    end = target.ends[start]
    want = target.body(start, end)
    result = compare(func["body"], want, func["relocations"])
    window = dict(
        id=f"{PREFIX}{start:x}", label=LABEL, component="assets", target="node115", start=start, end=end,
        target_body_sha256=sha(want),
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=0, body_sha256=sha(func["body"])),
        source_kind="independent Rust rebuild",
        boundary_basis="Complete .eh_frame .text FDE; whole compiled function of the same length (rustc 1.95.0, thin LTO)",
        evidence=f"{REL}/windows.json",
        relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", 0]))
    doc = dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256, bodies_sha256=sha(func["body"]),
               windows=[window], relocations=[func["relocations"]],
               non_relocation_difference_offsets=[result["non_relocation_difference_offsets"]],
               raw_equal_bytes=[result["raw_equal_bytes"]])
    return doc, func["body"]


def load():
    return json.loads((HERE / "windows.json").read_text()), (HERE / "bodies.bin").read_bytes()


def verify(doc=None, bodies=None, quiet=False):
    if doc is None:
        doc, bodies = load()
    if sha(bodies) != doc["bodies_sha256"]:
        raise ValueError("bodies.bin digest mismatch")
    target, taken = Target(), others()
    totals = [0, 0, 0]
    for k, (window, rows) in enumerate(zip(doc["windows"], doc["relocations"])):
        start, end = window["start"], window["end"]
        if PHRASE not in window["label"]:
            raise ValueError("candidate window must say so in its label")
        if start != START or target.ends.get(start) != end or overlaps(taken, start, end):
            raise ValueError(f"bad extent at {start:#x}")
        want = target.body(start, end)
        at = window["source"]["offset"]
        have = bodies[at:at + end - start]
        if sha(want) != window["target_body_sha256"] or sha(have) != window["source"]["body_sha256"]:
            raise ValueError(f"digest mismatch at {start:#x}")
        result = compare(have, want, rows)
        if result["non_relocation_difference_offsets"] != doc["non_relocation_difference_offsets"][k]:
            raise ValueError(f"difference outside relocations not recorded at {start:#x}")
        if result["raw_equal_bytes"] != doc["raw_equal_bytes"][k]:
            raise ValueError("raw-equal count differs")
        size, equal = result["bytes"], result["raw_equal_bytes"]
        totals = [totals[0] + 1, totals[1] + size, totals[2] + equal]
        if not quiet:
            diffs = result["non_relocation_difference_offsets"]
            print(f"{start:#x} {size} B raw-equal {equal} relocations {len(rows)} "
                  f"differences outside relocations {len(diffs)} at {[hex(d) for d in diffs]}")
    if not quiet:
        print("functions %d, bytes %d, raw-equal %d (unmatched same-extent candidate)" % tuple(totals))
    return tuple(totals)


def operands():
    doc, _ = load()
    target = Target()
    slots = target.relative()
    for window, rows in zip(doc["windows"], doc["relocations"]):
        start = window["start"]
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
                text = f"{section} {data[:16].hex()}"
            print(f"  +{at:#x} kind {row['kind']} {row['symbol'][:70]} | {address:#x} {text}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    for flag in ("--generate", "--verify", "--operands"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    if args.build:
        doc, body = documents(Target(), built(args.build))
        text = json.dumps(doc, indent=1) + chr(10)
        if args.generate:
            (HERE / "bodies.bin").write_bytes(body)
            (HERE / "windows.json").write_text(text)
        if (HERE / "bodies.bin").read_bytes() != body or (HERE / "windows.json").read_text() != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("build reproduces bodies.bin", sha(body))
    if args.operands:
        operands()
    verify()


if __name__ == "__main__":
    main()
