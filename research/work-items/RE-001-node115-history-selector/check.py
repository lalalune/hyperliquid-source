"""Compare #115's selected history row and follow the compiled search edge."""
import csv
import json
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not (__debug__ and u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
VA, SEARCH, MEMCMP = 0x292dff0, 0x24c7190, 0x64dfb50
T = u.load_target()
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(va):
    return T.body(va, T.fdes[va]["end"] - va)


def context():
    chain = [
        (0x2af7150, 0x2af6580, [0x2af7435]),
        (0x2af6580, 0x2cfb470, [0x2af6ee4]),
        (0x2cfb470, 0x235f5f0, [0x2cfb4b0]),
        (0x235f5f0, VA, [0x235f689, 0x235f81d]),
        (VA, SEARCH, [0x292e1b2]),
    ]
    instructions = {}
    for parent, callee, sites in chain:
        ops = list(MD.disasm_lite(body(parent), parent))
        if not ([ip for ip, _, op, arg in ops if op == "call" and arg == hex(callee)] == sites):
            raise AssertionError()
        instructions.update({ip: (n, op, arg) for ip, n, op, arg in ops})
    anchors = [0x2af720e, 0x2af72e0, 0x2af73a5, 0x2af76a0, 0x2af76d9, 0x2af7783]
    locations = {}
    with open(u.TARGET, "rb") as f:
        elf = ELFFile(f)
        relocs = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                  if r["r_offset"] == MEMCMP or 0x6448148 <= r["r_offset"] <= 0x64481c0}
        slot = relocs[MEMCMP]
        if not (slot["r_info_type"] == 6 and slot["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(slot["r_info_sym"]).name == "memcmp"):
            raise AssertionError()
        for i, ip in enumerate(anchors):
            va = 0x6448148 + 24*i
            n, op, arg = instructions[ip]
            if not (op == "lea" and "[rip +" in arg and n == 7):
                raise AssertionError()
            if not (ip+n+struct.unpack("<i", T.body(ip+3, 4))[0] == va):
                raise AssertionError()
            r = relocs[va]
            if not (r["r_info"] == 8 and r["r_addend"] == 0x44f5d5):
                raise AssertionError()
            off = T._offset(".data.rel.ro", va)
            length, line, column = struct.unpack_from("<QII", T.data, off+8)
            pos = T._offset(".rodata", r["r_addend"])
            path = T.data[pos:pos+length].decode()
            if not (path == "node/src/consensus/execution_state.rs"):
                raise AssertionError()
            if not (line == [128, 138, 139, 153, 154, 155][i]):
                raise AssertionError()
            locations[hex(ip)] = [va, path, line, column]
    selected = [0x2af6de6, 0x2af6deb, 0x2af6df5, 0x2af6e01, 0x2af6ecf, 0x2af6ed7,
                0x235f609, 0x235f60d, 0x235f622, 0x235f65d, 0x235f664, 0x235f68e, 0x235f699]
    return dict(chain=chain, locations=locations, memcmp_got=MEMCMP,
                operands={hex(ip): instructions[ip] for ip in selected})


def addresses(va, raw, fields):
    return [va + i + 4 + struct.unpack_from("<i", raw, i)[0] for i in fields]


def compare(syms, name, va, expected):
    obj, sec, pos, size = syms[name]
    code, raw = obj.section(sec), body(va)
    if not (pos == 0 and size == len(code) == len(raw)):
        raise AssertionError()
    rels = obj.relocations(sec)
    if not (set(rels) == set(expected)):
        raise AssertionError()
    if not (addresses(va, raw, expected) == list(expected.values())):
        raise AssertionError()
    refs = []
    for k, dest in expected.items():
        kind, sym, add = rels[k]
        if not (add == -4 and code[k:k+4] == bytes(4)):
            raise AssertionError()
        symbol = obj.symbol(sym)
        if dest == MEMCMP:
            if not (kind == 9 and symbol == "memcmp"):
                raise AssertionError()
        else:
            if not (kind == 4 and "VecDeque" in symbol and "binary_search_by" in symbol):
                raise AssertionError()
        refs.append(dict(offset=k, width=4, kind=kind, symbol=symbol, addend=add, destination=dest))
    result = bp.compare(code, raw, refs)
    if not (result["relocation_qualified"] and result["raw_equal_bytes"] == size-4*len(refs)):
        raise AssertionError()
    masks = [(k, 4) for k in expected]
    frame = T.frame(va)
    if not (u.cause(obj.frame(sec, pos), frame) == "equal" and frame["lsda"] is None):
        raise AssertionError()
    if not (u.cause(obj.frame(sec, pos), dict(frame, range=size-1)) == "range"):
        raise AssertionError()
    for i in range(size):
        changed = bytearray(raw)
        changed[i] ^= 1
        if not (not u.same_code(code, masks, changed) or addresses(va, changed, expected) != list(expected.values())):
            raise AssertionError()
    if not (all(not u.same_code(code, masks, bad) for bad in (raw[:-1], raw+b"\0"))):
        raise AssertionError()
    twins = {hex(a): addresses(a, body(a), expected) for a, f in T.fdes.items()
             if f["end"]-a == size and u.same_code(code, masks, body(a))}
    if not (hex(va) in twins):
        raise AssertionError()
    record = dict(start=va, end=va+size, symbol=name, source_body_sha256=bp.digest(code),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), relocations=refs,
                  comparison=result, masked_matches=twins, unwind="equal", fde=frame["fde"],
                  cie=frame["cie"].hex(), cfa=frame["cfa"].hex())
    return code, record


def build_result(root):
    if not ((root/"main.rs").read_bytes() == (P/"probe.rs").read_bytes()):
        raise AssertionError()
    objects = [u.Object(p.read_bytes()) for p in sorted(root.glob("history.history.*rcgu.o"))]
    syms = {name: (o, s, x, n) for o in objects for names, s, x, n in o.functions() for name in names}
    code, row = compare(syms, "project", VA, {284: MEMCMP, 451: SEARCH})
    helper, search = compare(syms, row["relocations"][1]["symbol"], SEARCH,
                             dict.fromkeys([68, 180, 264, 369, 412], MEMCMP))
    if not (len(code) == 561 and len(helper) == 459):
        raise AssertionError()
    if not (row["masked_matches"] == {hex(VA): [MEMCMP, SEARCH], "0x53d78c0": [MEMCMP, 0x57fc1b0]}):
        raise AssertionError()
    search["source_hex"] = helper.hex()
    return code, row, search


def register(data, report, row):
    if not (P.parent == ITEMS):
        raise AssertionError()
    ev, src = str(P/"comparison.json"), str(P/"body.bin")
    key = "node115-history-selector-292dff0"
    if not (all(w["id"] == key for w in load()["windows"] if w["target"] == "node115"
               and w["start"] < row["end"] and w["end"] > VA)):
        raise AssertionError()
    window = dict(id=key, target="node115", start=VA, end=row["end"], component="consensus",
                  label="Execution history selector over nested L1 maps, returning owner and payload reference",
                  boundary_basis="Full FDE and STT_FUNC, matching unwind, two filter sites from execution_state.rs path",
                  source_kind="Rust 1.95.0 ThinLTO layout representative", evidence=ev,
                  source=dict(path=src, offset=0, length=len(data), encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  target_body_sha256=row["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["row", "relocations"]))
    upsert_windows([window], shard="research/byte-windows/fp-consensus.json",
                   evidence={src: bp.digest(data), ev: bp.digest(report)})


if __name__ == "__main__":
    if not (sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    a, b = map(Path, sys.argv[1:3])
    if not (a.resolve() != b.resolve()):
        raise AssertionError()
    code, row, helper = build_result(a)
    if not ((code, row, helper) == build_result(b)):
        raise AssertionError()
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        entries = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(VA)]
    if not (entries == [[hex(VA), hex(row["end"]), "561", "", "33168", ""]]):
        raise AssertionError()
    doc = dict(target_sha256=u.SHA256, context=context(), row=row, search=helper,
               map_sha256=bp.digest(Path("src/node115-base/src/l1_map.rs").read_bytes()),
               probe_sha256=bp.digest((P/"probe.rs").read_bytes()))
    report = (json.dumps(doc, indent=1)+"\n").encode()
    print("Linux x86-64 #115", u.SHA256)
    for path, blob in [(P/"body.bin", code), (P/"comparison.json", report)]:
        if "--write" in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes() == blob):
            raise AssertionError()
        print(path.name, bp.digest(blob))
    print("0x292dff0 553/561 raw, 553/553 stable, 2 fields, normalized unwind equal")
    print("0x24c7190 439/459 raw, 439/439 stable, 5 fields, normalized unwind equal, already registered")
    print("Two builds, six Location records, 1020 low-bit controls, +/-1 lengths and shortened FDEs")
    if "--register" in sys.argv:
        register(code, report, row)
