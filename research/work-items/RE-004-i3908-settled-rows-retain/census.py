#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x2317810 and 0x5b2c080 with the node.

  --build DIR [--generate]  read settle from the save-temps objects in DIR (replay.sh) and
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
LABEL = ("Vec::retain that adds the amount of every row with a zero word +0x20 to a total per user and drops the row; "
         "saturating with an overflow alert, touches the lazy static 0x64f01c0 ({:#x})")

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

# symbol part, destination: function start, ("got", callee), ("loc", file, line, column), ("lazy", address, init
# function) ("import", name)
# or ("vtable", address, words); a vtable word is a number or None for a pointer into .text
def fields(entry, or_default):
    lazy = ("SHARED", ("lazy", 0x64F01C0, 0x1568DE0))
    once = [("", ("vtable", 0x63FE250, (0, 8, 8, None, None))),
            ("", ("loc", b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20)),
            ("Once4call", ("got", 0x5C87D50))]
    calls = [("L1Map$LT$K$C$V$GT$5entry", entry), ("10or_default", or_default)]
    overflow = [("", ("loc", b"l1/src/qtys/mod.rs", 835, 1)), ("base5alert", ("got", 0x4524E40))]
    return ([*calls, lazy, *calls, lazy, lazy, lazy, *once, *overflow, lazy, *overflow, lazy, lazy, lazy, *once,
             ("memmove", ("import", b"memmove")), ("_Unwind_Resume", 0x63F0A50)])


# The node has the function twice. Only the two map functions it calls differ.
COPIES = [(0x2317810, 0x2317B04, fields(0x2DB1410, 0x24239E0)), (0x5B2C080, 0x5B2C374, fields(0x4DC2D80, 0x4DA3F20))]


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

    def imports(self):
        """Names of the dynamic symbols bound to GOT slots, by slot address."""
        at = {s["name"]: s["offset"] for s in self.sections}
        table = next(s for s in self.sections if s["name"] == ".rela.dyn")
        found = {}
        for o, i, _ in struct.iter_unpack("<QQq", self.data[table["offset"]:table["offset"] + table["size"]]):
            if i & 0xFFFFFFFF == 6:
                name = at[".dynstr"] + struct.unpack_from("<I", self.data, at[".dynsym"] + 24 * (i >> 32))[0]
                found[o] = self.data[name:self.data.index(0, name)]
        return found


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
    funcs = [f for obj in sorted(Path(build).glob("main.*.o")) for f in parse_obj_funcs(obj) if "main6settle" in f["symbol"]]
    if len(funcs) != 1:
        raise ValueError(f"expected one settle in {build}, found {len(funcs)}")
    for row in funcs[0]["relocations"]:
        # The ThinLTO promotion suffix depends on the build directory; drop it.
        row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
    return funcs[0]


def check_fields(target, rows, copy):
    """Each relocation field of the node must refer to what the rebuilt symbol stands for."""
    start, end, fields = COPIES[copy]
    slots, body = target.relative(), target.body(start, end)
    if len(rows) != len(fields):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(fields)}")
    for row, (part, want) in zip(rows, fields):
        at = row["offset"]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"]
        if isinstance(want, int):
            ok &= dest == want and (dest in target.ends or part == "_Unwind_Resume")
        elif want[0] == "got":
            ok &= slots.get(dest) == want[1]
        elif want[0] == "import":
            ok &= target.imports().get(dest) == want[1]
        elif want[0] == "lazy":
            # A LazyLock in .data holds its init function until first use.
            ok &= dest == want[1] and target.read(dest, 8)[0] == ".data"
            ok &= slots.get(dest) == want[2] and want[2] in target.ends
        elif want[0] == "vtable":
            words = struct.unpack(f"<{len(want[2])}Q", target.read(want[1], 8 * len(want[2]))[1])
            ok &= dest == want[1] and row["symbol"].startswith("anon.")
            for i, (word, expected) in enumerate(zip(words, want[2])):
                ok &= slots.get(dest + 8 * i) in target.ends if expected is None else word == expected
        else:
            size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
            ok &= (target.read(slots[dest], size)[1], line, column) == want[1:]
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want}")


def check(target, body, rows, copy):
    start, end, _ = COPIES[copy]
    if target.ends.get(start) != end:
        raise ValueError("FDE extent differs")
    result = compare(body, target.body(start, end), rows)
    if not result["relocation_qualified"]:
        raise ValueError(f"differences outside relocations at {result['non_relocation_difference_offsets']}")
    check_fields(target, rows, copy)
    return result


def documents(target, func):
    windows, equal = [], []
    for copy, (start, end, _) in enumerate(COPIES):
        equal.append(check(target, func["body"], func["relocations"], copy)["raw_equal_bytes"])
        windows.append(dict(
            id=f"node115-i3908-settled-rows-retain-{start:x}", label=LABEL.format(start), component="assets",
            target="node115", start=start, end=end, target_body_sha256=sha(target.body(start, end)),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=0, length=len(func["body"]),
                        body_sha256=sha(func["body"])),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .eh_frame FDE vs whole STT_FUNC of the rebuild (rustc 1.95.0, thin LTO), equal lengths",
            evidence=f"{REL}/windows.json",
            relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", 0])))
    return dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256, bodies_sha256=sha(func["body"]),
                windows=windows, relocations=[func["relocations"]], raw_equal_bytes=equal)


def verify(target=None, bodies=None):
    target = target or Target()
    doc = json.loads((HERE / "windows.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes() if bodies is None else bodies
    if sha(bodies) != doc["bodies_sha256"] or len(doc["windows"]) != len(COPIES):
        raise ValueError("bodies.bin digest mismatch")
    results = []
    for copy, (start, end, _) in enumerate(COPIES):
        window, result = doc["windows"][copy], check(target, bodies, doc["relocations"][0], copy)
        if (window["start"], window["end"], window["source"]["body_sha256"], window["target_body_sha256"]) != (
                start, end, sha(bodies), sha(target.body(start, end))) or result["raw_equal_bytes"] != doc["raw_equal_bytes"][copy]:
            raise ValueError("windows.json differs")
        results.append(result)
    return results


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
            (HERE / "windows.json").write_text(text, encoding="utf-8")
        if (HERE / "bodies.bin").read_bytes() != func["body"] or (HERE / "windows.json").read_text(encoding="utf-8") != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("build reproduces bodies.bin", sha(func["body"]))
    for (start, _, names), r in zip(COPIES, verify(target)):
        print(f"{start:#x} {r['bytes']} B equal outside relocations, raw-equal {r['raw_equal_bytes']}, "
              f"{len(names)} relocation fields bound")


if __name__ == "__main__":
    main()
