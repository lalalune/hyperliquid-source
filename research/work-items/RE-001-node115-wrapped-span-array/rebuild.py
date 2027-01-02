"""RE-001 #3929. Rebuild the 248-byte ring cleanup and link from its caller."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, "tools")
import unwind_compare_115 as unwind
from byte_progress import compare
from elf_index import sections


HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-001-i3929-wrapped-span-order")
START, SIZE = 0x230C870, 227
CALLER = 0x2351D60
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0", "-Clto=thin",
         "-Ccodegen-units=1", "-Cllvm-args=-inline-threshold=450",
         "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true"]


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp)
        (p / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--out-dir", str(p),
                        str(p / "probe.rs")], check=True)
        path, = p.glob("probe.probe.*rcgu.o")
        obj = unwind.Object(path.read_bytes())
        units = {}
        for names, section, offset, size in obj.functions():
            for name in ("Owner", "Other"):
                if any("drop_in_place" in x and "5probe5" + name in x for x in names):
                    check(name not in units and offset == 0, names)
                    units[name] = (section, size)
        control, n = units["Other"]
        negative, _ = obj.body(control, 0, n)
        check(n == 228 and negative[10] == 3, "tag-three control")
        section, n = units["Owner"]
        raw, ranges = obj.body(section, 0, n)
        check(n == SIZE and raw[10] == 2, "tag-two cleanup")
        fields = []
        for pos, (kind, sym, addend) in sorted(obj.relocations(section).items()):
            name = obj.symbol(sym)
            role, = [key for key in ("5probe4rest", "5probe3run", "sdallocx",
                                     "_Unwind_Resume", "16panic_in_cleanup") if name.endswith(key)]
            check(kind == (9 if role in ("sdallocx", "16panic_in_cleanup") else 4)
                  and addend == -4 and raw[pos:pos+4] == bytes(4), name)
            fields.append(dict(offset=pos, width=4, kind=kind, addend=addend, symbol=role))
        check(len(fields) == 8 and tuple((r["offset"], 4) for r in fields) == ranges, fields)
        return raw, fields, obj.frame(section, 0), sha(negative)


def infer(caller, peer, ends):
    # Every site here lies outside the function being compared.
    def edge(buf, address, off):
        if buf[off] == 0xE8:
            size = 5
        else:
            check(buf[off:off+2] in (b"\xff\x15", b"\xff\x25"), (address, off))
            size = 6
        return address + off + size + struct.unpack_from("<i", buf, off + size - 4)[0]

    def unique(*sites):
        value, = {edge(caller, CALLER, off) for off in sites}
        return value

    check(unique(940, 970) == START, "incoming calls")
    roles = {"5probe4rest": unique(561, 576), "5probe3run": unique(615, 626, 686, 697, 803, 872),
             "sdallocx": unique(653, 726, 836, 899), "_Unwind_Resume": unique(908, 986),
             "16panic_in_cleanup": unique(847, 913, 991, 997)}
    check(len(set(roles.values())) == 5, "role alias")
    for role, size in (("5probe4rest", 985), ("5probe3run", 311)):
        check(ends[roles[role]] - roles[role] == size, role)
    check({edge(peer, 0x236C270, off) for off in (831, 842, 926, 1060, 1071, 1123)}
          == {roles["5probe3run"]}, "separate 248-byte collection")
    return roles


def place(raw, fields, roles, shift=None, omit=None):
    result = bytearray(raw)
    for field in fields:
        off = field["offset"]
        if off == omit:
            continue
        dest = roles[field["symbol"]] + int(off == shift)
        struct.pack_into("<i", result, off, dest + field["addend"] - (START + off))
    return bytes(result)


def replay():
    elf = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(elf) == TARGET, "wrong target")
    table = Path("work/index/node-115-fde.tsv").read_bytes()
    check(sha(table) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "FDE index")
    ends = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(table.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
    check(ends[START] == START + SIZE and ends[CALLER] == CALLER + 1003
          and ends[0x236C270] == 0x236C701, "extents")
    text, = [s for s in sections(elf) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(version)
    raw, fields, frame, control = build()
    caller = elf[CALLER+delta:ends[CALLER]+delta]
    peers = elf[0x236C270+delta:ends[0x236C270]+delta]
    roles = infer(caller, peers, ends)
    linked = place(raw, fields, roles)
    observed = elf[START+delta:ends[START]+delta]
    check(linked == observed, "linked body")
    check(all(linked != elf[START+delta+j:ends[START]+delta+j] for j in (-1, 1)), "boundaries")
    archived = (OLD / "bodies.bin").read_bytes()
    check(sha(archived) == "16d18665f2e5ae70898474f7a590420542e7111e8cccd71fcee9a238b8eff5b3", "control")
    prior = compare(archived, observed, fields)
    result = compare(raw, observed, fields)
    check(prior["non_relocation_difference_offsets"] == [77, 78, 79], "tuple order")
    check(result["raw_equal_bytes"] == 199 and result["equal_non_relocation_bytes"] == 195, "array")
    target = unwind.Image(elf, unwind.TARGET_NAMES).frame(START)
    check(not unwind.differences(frame, target) and unwind.cause(frame, target) == "equal", "frame")
    check(len(target["sites"]) == 5 and len(target["lsda"]) == 33, "LSDA")
    for field in fields:
        pos = field["offset"]
        check(place(raw, fields, roles, shift=pos) != observed, ("shift", pos))
        check(place(raw, fields, roles, omit=pos) != observed, ("omit", pos))
    for i in range(SIZE):
        changed = bytearray(linked)
        changed[i] ^= 1
        check(changed != observed, ("corruption", i))
    for key in ("lsda", "cfa"):
        changed = bytearray(frame[key])
        changed[-1] ^= 1
        check(unwind.differences(dict(frame, **{key: bytes(changed)}), target) == [key], key)
    print(f"{START:#x} raw 196 -> 199, literals 192 -> 195/195, linked 227/227")
    print("Caller", hex(CALLER), {k: hex(v) for k, v in roles.items()})
    print("Unwind equal", unwind.FIELDS, len(target["sites"]), "sites")
    print("Rejected 8 shifts, 8 omissions, 227 flips, two shifted ranges and two unwind corruptions")
    records = dict(target_sha256=TARGET, start=START, end=START+SIZE, target_body_sha256=sha(observed),
                   compiler=version, flags=FLAGS, tag_three_sha256=control, caller_sha256=sha(caller),
                   peer_sha256=sha(peers), roles=roles, relocations=fields, prior=prior, raw=result,
                   cfa_hex=frame["cfa"].hex(), lsda_hex=frame["lsda"].hex(), sites=frame["sites"],
                   linked=compare(linked, observed, []))
    return {"compiler.bin": raw, "placed.bin": linked,
            "records.json": (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    for name, content in replay().items():
        dest = HERE / name
        if args.emit:
            dest.write_bytes(content)
        check(dest.read_bytes() == content, name)
        print(sha(content), name)
