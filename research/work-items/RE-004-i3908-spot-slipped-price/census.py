#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x3695f00 with the node.

  --build DIR [--generate]  read slipped_price from the save-temps objects in DIR (replay.sh) and
                            check (or with --generate write) bodies.bin and windows.json
  --verify                  check the committed files against node #115 (default)

All bytes outside relocation fields must be equal, and every relocation field must refer to the
expected destination (FIELDS). bodies.bin holds the object code as compiled. MIT.
"""
import argparse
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
START, END = 0x3695F00, 0x36961DA
LABEL = ("Spot price moved by a fraction and rounded to the tick: mid price row by token, first pair quoted in token 0, "
         "rounded float, tick size 0x3be2a50, refusals 9 and 10 (0x3695f00)")

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

# symbol part, destination: function start, ("got", callee), ("loc", line, column) or ("const", address, hex bytes)
FIELDS = [
    ("search", 0x4556410),
    ("", ("const", 0x4559C0, "00000000000000800000000000000080")),
    ("", ("const", 0x451210, "00003043000030450000000000000000")),
    ("", ("const", 0x450170, "00000000000030430000000000003045")),
    ("", ("const", 0x4592B0, "000000000000f03f")),
    ("round", ("got", 0x63EFE40)),
    ("", ("const", 0x459090, "000000000000f043")),
    ("", ("const", 0x459090, "000000000000f043")),
    ("", ("const", 0x459360, "000000000000e043")),
    ("", ("const", 0x458D58, "ffffffffffffef43")),
    ("tick", 0x3BE2A50),
    ("", ("loc", 119, 33)),
    ("unwrap_failed", ("got", 0x1680C10)),
    ("", ("loc", 590, 25)),
    ("panic_bounds_check", ("got", 0x1680CBF)),
]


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
                name, _, shndx, value, _ = sym_rows.get(r_info >> 32, ('', 0, 0, 0, 0))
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
                if 0 < shndx < len(shdrs):
                    so = shdrs[e_shstrndx]['offset'] + shdrs[shndx]['name_off']
                    if data[so:data.index(0, so)].startswith(b'.rodata'):
                        # The compiled constant itself, to be compared with the node's.
                        sec = shdrs[shndx]
                        begin = value + r_addend + 4
                        rows[-1]['constant'] = data[sec['offset'] + begin:sec['offset'] + min(begin + 16, sec['size'])].hex()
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
                {'offset': r['offset'] - val, 'kind': r['kind'], 'addend': r['addend'], 'width': 4, 'symbol': r['symbol'],
                 **({'constant': r['constant']} if 'constant' in r else {})}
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
    funcs = [f for obj in sorted(Path(build).glob("slipped-*.o")) for f in parse_obj_funcs(obj) if "slipped_price" in f["symbol"]]
    if len(funcs) != 1:
        raise ValueError(f"expected one slipped_price in {build}, found {len(funcs)}")
    for row in funcs[0]["relocations"]:
        # The ThinLTO promotion suffix depends on the build directory; drop it.
        row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
    return funcs[0]


def check_fields(target, rows):
    """Each relocation field of the node must refer to what the rebuilt symbol stands for."""
    slots, body = target.relative(), target.body(START, END)
    if len(rows) != len(FIELDS):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(FIELDS)}")
    for row, (part, want) in zip(rows, FIELDS):
        at = row["offset"]
        dest = START + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"]
        if isinstance(want, int):
            ok &= dest == want and dest in target.ends
        elif want[0] == "got":
            ok &= slots.get(dest) == want[1]
        elif want[0] == "const":
            value = bytes.fromhex(want[2])
            ok &= dest == want[1] and target.read(want[1], len(value)) == (".rodata", value)
            ok &= bytes.fromhex(row.get("constant", "")).startswith(value)
        else:
            size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
            ok &= (line, column) == want[1:] and target.read(slots[dest], size)[1] == b"l1/src/spot_meta.rs"
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want}")


def check(target, body, rows):
    if target.ends.get(START) != END:
        raise ValueError("FDE extent differs")
    result = compare(body, target.body(START, END), rows)
    if not result["relocation_qualified"]:
        raise ValueError(f"differences outside relocations at {result['non_relocation_difference_offsets']}")
    check_fields(target, rows)
    return result


def documents(target, func):
    result = check(target, func["body"], func["relocations"])
    window = dict(
        id=f"node115-i3908-spot-slipped-price-{START:x}", label=LABEL, component="assets", target="node115",
        start=START, end=END, target_body_sha256=sha(target.body(START, END)),
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=0, length=len(func["body"]),
                    body_sha256=sha(func["body"])),
        source_kind="first-party clean-room rebuild",
        boundary_basis="Complete #115 .eh_frame FDE vs whole STT_FUNC of the rebuild (rustc 1.95.0, thin LTO), equal lengths",
        evidence=f"{REL}/windows.json",
        relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", 0]))
    return dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256, bodies_sha256=sha(func["body"]),
                windows=[window], relocations=[func["relocations"]], raw_equal_bytes=[result["raw_equal_bytes"]])


def verify(target=None, bodies=None):
    target = target or Target()
    doc = json.loads((HERE / "windows.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes() if bodies is None else bodies
    window, rows = doc["windows"][0], doc["relocations"][0]
    result = check(target, bodies, rows)
    if sha(bodies) != doc["bodies_sha256"] or window["source"]["body_sha256"] != sha(bodies):
        raise ValueError("bodies.bin digest mismatch")
    if window["target_body_sha256"] != sha(target.body(START, END)) or [result["raw_equal_bytes"]] != doc["raw_equal_bytes"]:
        raise ValueError("windows.json differs")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    target = Target()
    if args.build:
        func = built(args.build)
        text = json.dumps(documents(target, func), indent=1) + "\n"
        if args.generate:
            (HERE / "bodies.bin").write_bytes(func["body"])
            (HERE / "windows.json").write_text(text)
        if (HERE / "bodies.bin").read_bytes() != func["body"] or (HERE / "windows.json").read_text() != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("build reproduces bodies.bin", sha(func["body"]))
    r = verify(target)
    print(f"{START:#x} {r['bytes']} B equal outside relocations, raw-equal {r['raw_equal_bytes']}, "
          f"{len(FIELDS)} relocation fields bound")


if __name__ == "__main__":
    main()
