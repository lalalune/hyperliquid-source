#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x55cee20 and 0x55cf140 with the node.

  --build DIR [--generate]  read check_deployer from the save-temps objects in DIR (replay.sh) and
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
LABEL = ("Deployer check of a spot deploy action: the token (or the pair's base token) must belong to the user, or "
         "have no deployer for an active validator or the zero address ({:#x})")

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

# symbol part, destination: function start, ("got", callee), ("bytes", text), ("loc", file, line, column) or ("table",),
# a jump table whose entries must select the same instructions as in the rebuild
UNWRAP = [("", ("loc", b"l1/src/spot_meta.rs", 119, 33)), ("option13unwrap_failed", ("got", 0x1680C10))]
FREE = ("_rjem_sdallocx", ("got", 0x635DE30))
FIELDS = [(".rodata.", ("table",)), ("_rjem_malloc", ("got", 0x6355830)),
          ("base19is_active_validator", ("got", 0x36C8430)), *UNWRAP, FREE, FREE, ("box_new_uninit", 0x543BF40),
          ("", ("bytes", b"deployer has not deployed a spot token")), *UNWRAP,
          ("handle_alloc_error", ("got", 0x141E251)), ("", ("loc", b"l1/src/spot_meta.rs", 590, 25)),
          ("panic_bounds_check", ("got", 0x1680CBF)), FREE, ("_Unwind_Resume", 0x63F0A50)]
COPIES = [(0x55CEE20, 0x55CF132, FIELDS), (0x55CF140, 0x55CF452, FIELDS)]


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
        for row in frelas:
            # Entries of a 32-bit jump table: relocation S + A - P against .text, relative to the table here.
            table = next((s for s in shdrs if row['symbol'].startswith('.rodata.') and s['type'] == 1
                          and data[(n := shdrs[e_shstrndx]['offset'] + s['name_off']):data.index(0, n)].decode() == row['symbol']), None)
            if table and table['idx'] in relas and table['size'] % 4 == 0:
                row['table'] = [r['addend'] - r['offset'] - val for r in sorted(relas[table['idx']], key=lambda r: r['offset'])]
        funcs.append({
            'obj': obj_path.name,
            'symbol': nm,
            'size': sz,
            'body': body,
            'relocations': frelas,
        })
    return funcs


def built(build):
    funcs = [f for obj in sorted(Path(build).glob("main.*.o")) for f in parse_obj_funcs(obj) if "check_deployer" in f["symbol"]]
    if len(funcs) != len(COPIES):
        raise ValueError(f"expected {len(COPIES)} copies in {build}, found {len(funcs)}")
    for row in (row for f in funcs for row in f["relocations"]):
        # The ThinLTO promotion suffix depends on the build directory; drop it.
        row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
    # The offset of the staking state, in the first `lea rdi, [r12 + offset]` after the allocation, orders them.
    funcs.sort(key=lambda f: -struct.unpack_from("<I", f["body"], f["body"].index(bytes.fromhex("498dbc24")) + 4)[0])
    return funcs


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
            ok &= slots.get(dest) == want[1] and want[1] in target.ends
        elif want[0] == "bytes":
            ok &= target.read(dest, len(want[1])) == (".rodata", want[1])
        elif want[0] == "table":
            entries = row["table"]
            section, raw = target.read(dest, 4 * len(entries))
            ok &= section == ".rodata" and len(entries) == 16
            ok &= [dest + e - start for e in struct.unpack(f"<{len(entries)}i", raw)] == entries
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


def documents(target, funcs):
    windows, equal, offset = [], [], 0
    for copy, ((start, end, _), func) in enumerate(zip(COPIES, funcs)):
        equal.append(check(target, func["body"], func["relocations"], copy)["raw_equal_bytes"])
        windows.append(dict(
            id=f"node115-fp-i3908-p02v-{start:x}", label=LABEL.format(start), component="assets",
            target="node115", start=start, end=end, target_body_sha256=sha(target.body(start, end)),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=offset, length=len(func["body"]),
                        body_sha256=sha(func["body"])),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .eh_frame FDE vs whole STT_FUNC of the rebuild (rustc 1.95.0, thin LTO), equal lengths",
            evidence=f"{REL}/windows.json",
            relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", copy])))
        offset += len(func["body"])
    return dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256,
                bodies_sha256=sha(b"".join(f["body"] for f in funcs)), windows=windows,
                relocations=[f["relocations"] for f in funcs], raw_equal_bytes=equal)


def verify(target=None, bodies=None):
    target = target or Target()
    doc = json.loads((HERE / "windows.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes() if bodies is None else bodies
    if sha(bodies) != doc["bodies_sha256"] or len(doc["windows"]) != len(COPIES):
        raise ValueError("bodies.bin digest mismatch")
    results = []
    for copy, (start, end, _) in enumerate(COPIES):
        window = doc["windows"][copy]
        at, size = window["source"]["offset"], window["source"]["length"]
        body = bodies[at:at + size]
        result = check(target, body, doc["relocations"][copy], copy)
        if (window["start"], window["end"], window["source"]["body_sha256"], window["target_body_sha256"]) != (
                start, end, sha(body), sha(target.body(start, end))) or result["raw_equal_bytes"] != doc["raw_equal_bytes"][copy]:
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
        funcs = built(args.build)
        bodies = b"".join(f["body"] for f in funcs)
        text = json.dumps(documents(target, funcs), indent=1) + "\n"
        if args.generate:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "windows.json").write_text(text)
        if (HERE / "bodies.bin").read_bytes() != bodies or (HERE / "windows.json").read_text() != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("build reproduces bodies.bin", sha(bodies))
    for (start, _, names), r in zip(COPIES, verify(target)):
        print(f"{start:#x} {r['bytes']} B equal outside relocations, raw-equal {r['raw_equal_bytes']}, "
              f"{len(names)} relocation fields bound")


if __name__ == "__main__":
    main()
