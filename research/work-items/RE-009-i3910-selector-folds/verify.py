"""RE-009 #3910. Static comparison of the three Linux x86-64 node #115 collectors."""
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Entry -> (row bytes, parent, parent call offset, bridge, fold).
PATHS = {0x231e880: (80, 0x273bd20, 0xcd, 0x29fa060, 0x24e59e0),
         0x231eb90: (48, 0x2d55d30, 0x23, 0x29fc240, 0x24e57b0),
         0x231ef30: (80, 0x273bb10, 0xcd, 0x29fb190, 0x24e63c0)}
# Left = 80-byte layout. Right = 48-byte layout.
SIZES = {80: 779, 48: 913}
VEC = {80: 0x22fc5b0, 48: 0x2304910}
LIST = {80: 0x2e4bdc0, 48: 0x2e4bb60}
GOT = {0x64e4e70: 0x5bbc210, 0x64df520: 0x1681da0, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x642d728: 0x43dae7}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
LOCATION = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/traits/accum.rs"


def location(raw, name):
    require(raw == struct.pack("<QQII", 0, len(LOCATION), 204, 1) and name == LOCATION,
            "sum overflow Location")


def roles(va):
    stride, _, _, bridge, _ = PATHS[va]
    vec = (4, "drop_in_place$LT$alloc..vec..Vec", VEC[stride])
    linked = (4, "linked_list..LinkedList", LIST[stride])
    reserve = (4, "do_reserve_and_handle", 0x231e050)
    resume = (4, "_Unwind_Resume", 0x63f0a50)
    cleanup = (9, "panic_in_cleanup", 0x64df4c0)
    free = (9, "_rjem_sdallocx" if stride == 80 else "_rjem_je_sdallocx", 0x64df4a0)
    copy = (9, "memcpy", 0x64df508)
    shift = int(stride == 48)
    common = {86+shift: (4, "FnOnce9call_once", 0x5bbd780),
              108+shift: (9, "global_registry", 0x64e4e70),
              178+shift: (4, "bridge_producer_consumer6helper", bridge),
              251: (2, ".data.rel.ro.", 0x642d728), 257: (9, "panic_const_add_overflow", 0x64df520)}
    if stride == 80:
        return common | {419: free, 509: copy, 545: free, 577: reserve, 617: linked,
                         680: reserve, 717: vec, 725: linked, 745: linked, 755: vec,
                         763: resume, 769: cleanup, 775: cleanup}
    return common | {327: free, 506: copy, 524: free, 578: reserve, 801: reserve,
                     839: vec, 849: linked, 864: vec, 872: resume, 885: linked,
                     895: vec, 903: resume, 909: cleanup}


def dest(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def body(im, start, size):
    require(im.fdes[start]["end"] == start + size, f"FDE {start:#x}")
    data = im.body(start, size)
    require(sum(i.size for i in MD.disasm(data, start)) == size, f"decode {start:#x}")
    return data


def anchors(im):
    # Slot and file checks adapted from RE-010-node115-reassess-collect (MIT).
    for slot, value in GOT.items():
        require(im.slots[slot] == hex(value), "RELA target")
        if slot != 0x642d728:
            require(value in im.fdes, "GOT function")
    off = im._offset(".data.rel.ro", 0x642d728)
    name = im._offset(".rodata", 0x43dae7)
    location(im.data[off:off+24], im.data[name:name+len(LOCATION)])
    at = im._offset(".plt", 0x63f0a50)
    stub = im.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63f0a50, 2) == 0x64ee178, "resume PLT")
    elf = ELFFile(io.BytesIO(im.data))
    for sec, va, kind, symbol in [(".rela.plt", 0x64ee178, 7, "_Unwind_Resume"),
                                   (".rela.dyn", 0x64df508, 6, "memcpy")]:
        tab = elf.get_section_by_name(sec)
        r, = [r for r in tab.iter_relocations() if r["r_offset"] == va]
        ref = elf.get_section(tab["sh_link"]).get_symbol(r["r_info_sym"])
        require((r["r_info_type"], r["r_addend"], ref.name) == (kind, 0, symbol), "external slot")
    edges = []

    def edge(src, size, offset, target):
        d = body(im, src, size)
        require(d[offset] == 0xe8 and dest(d, src, offset+1) == target and target in im.fdes,
                f"edge {src + offset:#x}")
        edges.append(dict(parent=src, end=src+size, site=src+offset, target=target,
                          window=d[offset-12:offset+5].hex()))
        return d

    dex = edge(0x2bdf210, 94, 0x50, 0x2d55d30)
    require(bytes.fromhex("0f108670090000") in dex, "dex rows")
    for va, (stride, parent, site, bridge, fold) in PATHS.items():
        large = stride == 80
        d = edge(parent, 521 if large else 314, site, va)
        if large:
            rows = 0x14e0 if va == 0x231e880 else 0x970
            require(b"\x0f\x10\x86"+struct.pack("<I", rows) in d, "L4 row base")
        edge(bridge, 793 if large else 978, 0xbd if large else 0xae, fold)
        edge(bridge, 793 if large else 978, 0x2b3 if large else 0x3bf, LIST[stride])
        ins = {i.address-fold: i.op_str for i in MD.disasm(body(im, fold, 790 if large else 552), fold)}
        base = "r13" if large else "r14"
        require(ins[0x66 if large else 0x50] == base+", 0x60"
                and ins[0xa0 if large else 0x82] == f"xmm0, xmmword ptr [{base} + 0x48]", "fold row")
        for kind, _, target in roles(va).values():
            if kind == 4 and target != 0x63f0a50:
                require(target in im.fdes, "function entry")
    edge(VEC[80], 100, 0x13, 0x2315b70)
    edge(LIST[80], 227, 0x74, 0x2315b70)
    for addr, size in ((VEC[48], 128), (LIST[48], 241)):
        d = body(im, addr, size)
        require(any(i.mnemonic == "add" and i.op_str.endswith(", 0x30")
                    for i in MD.disasm(d, addr)), "48-byte drop")
    # The two row layouts imply different destructor contracts. Check them even
    # though the compared functions only transfer complete rows with memcpy.
    checks = [
        (0x2315b70, 379, {
            0x43: ("add", "rbx, 0x50"),
            0x5b: ("mov", "rsi, qword ptr [r13 + r15 + 0x18]"),
            0x60: ("movabs", "rax, 0x8000000000000002"),
            0x77: ("mov", "rdi, qword ptr [r15 + 0x20]"),
            0x83: ("mov", "rax, qword ptr [r15 + 0x38]"),
            0x8c: ("mov", "r12, qword ptr [r15 + 0x40]"),
            0xe0: ("mov", "rax, qword ptr [r15 + 0x30]"),
            0xf6: ("imul", "rsi, rax, 0x58"),
        }),
        (VEC[48], 128, {
            0x19: ("lea", "r12, [rbx + 0x20]"),
            0x30: ("add", "r12, 0x30"),
            0x39: ("mov", "rsi, qword ptr [r12 - 8]"),
            0x43: ("mov", "rdi, qword ptr [r12]"),
            0x47: ("shl", "rsi, 4"),
        }),
    ]
    for va, size, ops in checks:
        instructions = {i.address-va: (i.mnemonic, i.op_str) for i in MD.disasm(body(im, va, size), va)}
        require(all(instructions.get(off) == expected for off, expected in ops.items()), "row drop")
    return edges


def check(va, src, fields, target):
    require(len(src) == len(target) == SIZES[PATHS[va][0]], "extent")
    values = roles(va)
    for (offset, (kind, role, want)), f in zip(values.items(), fields, strict=True):
        require((offset, kind, 4, -4) == (f["offset"], f["kind"], f["width"], f["addend"])
                and role in f["symbol"], "RELA role")
        require(src[offset:offset+4] == bytes(4) and dest(target, va, offset) == want, "binding")
    # Reserve unwinding drops the popped vector through the same entry as the output.
    drops = [f["symbol"] for f in fields if "drop_in_place" in f["symbol"]]
    require(len(set(drops)) == 1 and len(drops) == (2 if PATHS[va][0] == 80 else 3), "Vec drop")
    result = compare(src, target, fields)
    require(result["relocation_qualified"], "fixed bytes")
    return result


def controls(va, src, fields, target):
    def reject(data, rels):
        try:
            check(va, src, rels, data)
        except ValueError:
            return
        raise ValueError("accepted mutated collector")

    for i in range(len(target)):
        reject(target[:i] + bytes([target[i] ^ 1]) + target[i+1:], fields)
    for i, f in enumerate(fields):
        for bad in (dict(symbol="wrong"), dict(offset=f["offset"]+1), dict(addend=0), dict(kind=1)):
            reject(target, fields[:i]+[f | bad]+fields[i+1:])
    for start in PATHS:
        if start == va:
            continue
        other = PATHS[start][3]
        pos = fields[2]["offset"]
        swapped = target[:pos] + struct.pack("<i", other-va-pos-4) + target[pos+4:]
        require(compare(src, swapped, fields)["relocation_qualified"], "bridge swap setup")
        reject(swapped, fields)
    reject(target[:-1], fields)
    # Jumping over the zero-length update preserves output but changes a local branch.
    branch = 472 if PATHS[va][0] == 80 else 469
    require(target[branch-1:branch+1] == b"\x74\x28", "empty append")
    reject(target[:branch] + b"\x30" + target[branch+1:], fields)
    # A guard on an Option<Vec> is a different cleanup even at the same field.
    i = 11 if PATHS[va][0] == 80 else 10
    old = fields[i]["symbol"]
    wrong = old.replace("drop_in_place$LT$", "drop_in_place$LT$core..option..Option$LT$")
    reject(target, fields[:i]+[fields[i] | dict(symbol=wrong)]+fields[i+1:])


def encoded(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def decoded(frame):
    raw = {k: bytes.fromhex(v) if k in {"cfa", "cie", "lsda"} else v for k, v in frame.items()}
    raw["types"] = tuple(raw["types"])
    raw["sites"] = [tuple(row) for row in raw["sites"]]
    raw["filters"] = {int(k): tuple(v) for k, v in raw["filters"].items()}
    return raw


def signature(doc):
    # rustc hashes package paths. Retain spelling, suffix shape and repeated reference identity.
    ids = {}

    def tag(match):
        return f"<{ids.setdefault(match[0], len(ids))}>"

    def name(s):
        s = re.sub(r"(?<=17h)[0-9a-f]{16}(?=E(?:\.llvm\.[0-9]+)?$)", tag, s)
        return re.sub(r"(?<=\.llvm\.)[0-9]+$", tag, s)

    clean = json.loads(json.dumps(doc, sort_keys=True))
    for row in clean["records"]:
        row["caller"] = name(row["caller"])
        for item in [row, *row["relocations"]]:
            item["symbol"] = name(item["symbol"])
    return clean


def objects(doc):
    # Only compiler output. Keep the prior observations out of relocation placement.
    keys = ("caller", "symbol", "source_offset", "source_body_sha256", "relocations")
    return [{k: r[k] for k in keys} for r in doc["records"]]


def verify(built=None, write=False):
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node #115 identity")
    print(HERE.name, SHA)
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    doc = dict(node_sha256=SHA, edges=anchors(im), slots=GOT, location=LOCATION.decode(), records=[])
    corpus, census = HERE / "bodies.bin", HERE / "records.json"
    if built is None:
        require(not write, "fresh objects required for writes")
        archive = json.loads(census.read_text())
        buf = corpus.read_bytes()
        built = {}
        for item in archive["records"]:
            offset = item["source_offset"]
            src = buf[offset:offset+item["end"]-item["start"]]
            keys = ("symbol", "caller", "source_body_sha256", "relocations", "frame")
            built[item["start"]] = (src, {k: item[k] for k in keys})
    require(set(built) == set(PATHS), "collector set")
    require(len({row["relocations"][2]["symbol"] for _, row in built.values()}) == 3,
            "one bridge per collector")
    blob = bytearray()
    for va, (stride, parent, _, bridge, fold) in PATHS.items():
        src, row = built[va]
        require(len(src) == SIZES[stride] and digest(src) == row["source_body_sha256"], "object body")
        target = body(im, va, len(src))
        fields = row["relocations"]
        metrics = check(va, src, fields, target)
        tframe, sframe = im.frame(va), decoded(row["frame"])
        frame_match = unwind.cause(sframe, tframe)
        require(frame_match in ("equal", "padding") and sframe["sites"] == tframe["sites"]
                and len(sframe["sites"]) == (9 if stride == 80 else 10), "FDE or LSDA")
        controls(va, src, fields, target)
        row = row | dict(start=va, end=va+len(src), stride=stride, target_hex=target.hex(),
                         target_body_sha256=digest(target), source_offset=len(blob),
                         targets=[v[2] for v in roles(va).values()], comparison=metrics,
                         target_frame=encoded(tframe), unwind_match=frame_match)
        doc["records"].append(row)
        blob.extend(src)
        print(f"{parent:#x} -> {va:#x} -> {bridge:#x} -> {fold:#x}",
              "raw", metrics["raw_equal_bytes"], "/", len(src), "fixed",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "RELA", len(fields), "frame", frame_match, "LSDA", len(sframe["sites"]))
    print("Rejected 2471 one-bit body mutations, 216 RELA mutations, 6 bridge swaps, 3 truncations")
    print("Rejected 3 zero-length branch changes and 3 Option cleanup substitutions")
    if write:
        corpus.write_bytes(blob)
        census.write_text(json.dumps(doc, indent=2, sort_keys=True)+"\n")
    require(corpus.read_bytes() == blob, "archived bodies")
    require(signature(json.loads(census.read_text())) == signature(doc), "archived evidence")
    inputs = HERE / "objects.json"
    if write:
        inputs.write_text(json.dumps(objects(doc), indent=2, sort_keys=True)+"\n")
    require(json.loads(inputs.read_text()) == objects(json.loads(census.read_text())), "object projection")
    for p in (corpus, census):
        print(digest(p.read_bytes()), p.relative_to(ROOT).as_posix())


if __name__ == "__main__":
    verify()

