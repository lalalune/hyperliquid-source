"""ABCI slot removal to the storage batch. Static Rust and ELF comparison only."""
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARC = HERE.parent / "RE-009-i3923-abci-lthash-arc-link"
sys.path.insert(0, str(ARC))
import revm
from revm import SHA, h, u, require, sha

WINDOW_PREFIX = "node115-storage-abci-slot-batch-"
BATCH = 0x3d4c440
CALLER = 0x3c27d10
SCAN = 0x3d4a1f0
KEY = 0x3d47d20
CONCAT = 0x3d9e820
PARTS = 0x3d54580
ITER = 0x3d56240
WRITE = 0x3d5eba0
DIRECT = {0x124: KEY, 0x151: CONCAT, 0x1b4: ITER, 0x1d4: WRITE, 0x226: PARTS, 0x23e: ITER}
# Offsets of fields with the same role in the independent account delete.
PEER = {0x19: 17, 0x5a: 126, 0x151: 103, 0x17f: 148, 0x1bd: 178, 0x1d4: 203,
        0x1ea: 226, 0x1f5: 237, 0x213: 269, 0x21b: 277, 0x226: 260, 0x247: 289, 0x24f: 297}
GOT = {"rocksdb_writebatch_create": 0x5d34a00, "rocksdb_writebatch_delete": 0x5d34ac0,
       "rocksdb_writebatch_count": 0x5d34a40, "rocksdb_writebatch_destroy": 0x5d3a910,
       "sdallocx": 0x635de30, "panic_in_cleanup": 0x1680cab}


def ref(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def witnesses(t):
    account = 0x3d4c310
    sibling = HERE.parent / "RE-009-i3910-account-batch/census.json"
    rec, = [r for r in json.loads(sibling.read_bytes())["records"] if r["start"] == account]
    body = t.body(account)
    require(rec["placed_sha256"] == sha(body), "account delete")
    labels = {r["offset"]: r["destination"] for r in rec["bindings"]}
    dest = {off: ref(body, account, pos) for off, pos in PEER.items()}
    require(all(dest[k] == labels[v] for k, v in PEER.items()), "sibling changed")
    # Independently matched slot/iterator entries. Check the two failed
    # callees against the previous build, including their entire target hash.
    prior = json.loads((ARC/"joined.json").read_bytes())
    require(prior["target"] == SHA, "prior version")
    for va in set(DIRECT.values()):
        row = prior["rows"][hex(va)]
        require(row["target_body_sha256"] == sha(t.body(va)) and row["consistent"]
                and row["comparison"]["relocation_qualified"], "prior helper")
    dest.update({0x124: KEY, 0x1b4: ITER, 0x23e: ITER, 0x255: ref(t.body(ITER), ITER, 0x11c)})
    require(all(dest[k] == v for k, v in DIRECT.items()), "direct peer")
    return dest


def compare(path, node, t):
    build = json.loads((path/"build.json").read_bytes())
    for file, digest in build["inputs"].items():
        require(sha((path/file).read_bytes()) == digest, "input drift")
    linked = (path/"linked").read_bytes()
    elf = ELFFile(io.BytesIO(linked))
    symbols = elf.get_section_by_name(".symtab")
    dyn = elf.get_section_by_name(".dynsym")
    text = elf.get_section_by_name(".text")
    slots = {}
    for sec in (".rela.dyn", ".rela.plt"):
        for r in elf.get_section_by_name(sec).iter_relocations():
            if r["r_info_type"] in (6, 7) and not r["r_addend"]:
                slots[r["r_offset"]] = dyn.get_symbol(r["r_info_sym"]).name
            elif r["r_info_type"] == 8:
                slots[r["r_offset"]] = r["r_addend"]

    def read(va, size):
        i = va-text["sh_addr"]
        require(0 <= i <= text.data_size-size, "linked text")
        return text.data()[i:i+size]

    funcs = h.functions(path.glob("linked.linked*.rcgu.o"), "", strict=False)
    rows, failed, addr, code, objects = {}, {}, {}, {}, {}
    for va, label in [(CALLER, "remove_batch"), (SCAN, "4scan17h"), (BATCH, "5batch17h"),
                      (KEY, "8slot_key17h"), (CONCAT, "6concat17h"), (PARTS, "builders..Parts"),
                      (ITER, "IntoIter"), (WRITE, "DBWithThreadModeInner$GT$5write17h")]:
        native = t.body(va)
        require(node.body(va) == native, "FDE mismatch")
        fn, = [f for f in funcs if (label == f.name if va == CALLER else label in f.name) and (va != CONCAT or len(f.body) == len(native))]
        sym, = symbols.get_symbol_by_name(fn.name)
        addr[va], objects[va] = sym["st_value"], fn
        data = code[va] = read(addr[va], sym["st_size"])
        require(sym["st_info"]["type"] == "STT_FUNC" and len(data) == len(fn.body) and
                h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"], "link")
        if va in (ITER, WRITE):
            require(len(native) != len(data), "review helper")
            failed[hex(va)] = dict(symbol=fn.name, linked=addr[va], fde=t.fdes[va],
                                   object_hex=fn.body.hex(), linked_hex=data.hex(),
                                   node_hex=native.hex(), fields=fn.relocations)
            continue
        row = h.match(node, va, fn)
        require(row and row["consistent"], hex(va))
        if t.fdes[va]["lsda"] is not None:
            obj = ELFFile(io.BytesIO(fn.obj.data))
            row["lsda_hex"] = obj.get_section_by_name(".gcc_except_table."+fn.name).data().hex()
        row.update(linked_va=addr[va], linked_sha256=sha(data))
        rows[hex(va)] = row
    revm.frames(t, elf, rows, linked)
    for off, va in [(0x24, SCAN), (0x1da, BATCH)]:
        for start, body, goal in [(CALLER, t.body(CALLER), va), (addr[CALLER], code[CALLER], addr[va])]:
            require(body[off-1] == 0xe8 and ref(body, start, off) == goal, "caller")

    row = rows.pop(hex(BATCH))
    dest = witnesses(t)
    fn = objects[BATCH]
    native = t.body(BATCH)
    placed = bytearray(fn.body)
    require(len(native) == 601 and len(dest) == len(fn.fields) == 17, "batch extent")
    for binding, field in zip(row["bindings"], fn.fields, strict=True):
        off, name, kind = binding["offset"], binding["symbol"], binding["kind"]
        require(field["addend"] == -4 and off == field["offset"] and
                placed[off:off+4] == bytes(4), "RELA field")
        src = ref(code[BATCH], addr[BATCH], off)
        dst = dest[off]
        if off in DIRECT:
            va = DIRECT[off]
            require(kind == 4 and placed[off-1] == 0xe8 and name.removeprefix(".text.") == objects[va].name
                    and src == addr[va] and dst == va, "callee")
        elif name == "_Unwind_Resume":
            require(kind == 4 and placed[off-1] == 0xe8 and dst == 0x63f0a50, "resume")
            for image, at, mapping in ((t.data, dst, node.pointers), (linked, src, slots)):
                plt = ELFFile(io.BytesIO(image)).get_section_by_name(".plt")
                i = at-plt["sh_addr"]
                stub = plt.data()[i:i+6]
                require(i >= 0 and stub[:2] == b"\xff\x25" and mapping[ref(stub, at, 2)] == name, "PLT")
        else:
            panic = name.endswith("16panic_in_cleanup")
            role = "panic_in_cleanup" if panic else name
            linked_target = symbols.get_symbol_by_name(name)[0]["st_value"] if panic else name
            require(kind == 9 and slots[src] == linked_target and t.relative[dst] == GOT[role]
                    and slots.get(src+1) != linked_target and t.relative.get(dst+1) != GOT[role], "GOT")
        binding.update(destination=dst, probe_destination=src, peer_offset=PEER.get(off))
        struct.pack_into("<i", placed, off, dst-4-BATCH-off)
    require(placed == native and placed != t.read(BATCH+1, 601) and placed != native[:-1], "placement")
    for off in dest:
        bad = placed.copy()
        struct.pack_into("<i", bad, off, dest[off]+1-4-BATCH-off)
        require(bad != native and ref(bad, BATCH, off) != dest[off], "shifted destination")
    for i in range(len(native)):
        placed[i] ^= 1
        require(placed != native, "bit change")
        placed[i] ^= 1

    branches = [(0x40, 0x1a9), (0x78, 0x19d), (0x1c3, 0x1f0)]
    for start, data in ((BATCH, native), (addr[BATCH], code[BATCH])):
        ins = {i.address-start: i for i in t.disassemble(start, data)}
        for off, to in branches:
            require(ins[off].mnemonic == "je" and ins[off].operands[0].imm == start+to and to in ins, "exit")
        require(ins[0x70].op_str == "rcx, qword ptr [rax + 0x38]" and ins[0x74].op_str == "rcx, 2"
                and ins[0x22f].op_str == "r15, 0x60" and ins[0x233].op_str == "qword ptr [rsp + 0x48], r15",
                "row and cleanup cursor")
    row.update(object_hex=fn.body.hex(), linked_hex=code[BATCH].hex(), placed_sha256=sha(placed),
               exits=branches, byte_edits=601, shifted_destinations=17)
    return dict(target=SHA, build=build, records=[row], context=rows, unequal=failed), bytes(placed)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row["start"] == BATCH and row["end"] == BATCH+601 and
            bodies_sha == row["placed_sha256"] == row["target_body_sha256"], "window")
    path = HERE.relative_to(ROOT).as_posix()
    b, c = path+"/bodies.bin", path+"/census.json"
    window = dict(id=WINDOW_PREFIX+"3d4c440", target="node115", component="storage",
                  start=BATCH, end=BATCH+601, evidence=c, target_body_sha256=bodies_sha,
                  label="Slot table batch delete from ABCI prefix removal",
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and Rust 1.95.0 STT_FUNC, CFI and LSDA, 17 placed RELA fields",
                  source=dict(path=b, encoding="binary", offset=0, length=601, body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    # Same sharding protocol as RE-009-i3910-account-batch.
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())["shards"], "shard")
    register(HERE)
    doc = json.loads(index.read_bytes())
    row, = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    storage = json.loads(shard.read_bytes())
    doc["windows"].remove(row)
    storage["windows"].append(row)
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False)+"\n", encoding="utf-8")


if __name__ == "__main__":
    a, b = map(Path, sys.argv[1:3])
    require(a.resolve() != b.resolve(), "two builds")
    node, t = h.Node(), u.Target()
    out, body = compare(a, node, t)
    require((out, body) == compare(b, node, t), "build drift")
    record = h.dump(out)
    print("RE-009 #3923", SHA)
    for f, data in [("census.json", record), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (HERE/f).write_bytes(data)
        require((HERE/f).read_bytes() == data, f)
        print(f, sha(data))
    for row in out["records"] + list(out["context"].values()):
        print(hex(row["start"]), hex(row["end"]), row["comparison"], "LSDA", len(row.get("lsda_hex", ""))//2)
    for k, row in out["unequal"].items():
        print("unequal", k, len(row["linked_hex"])//2, "vs", len(row["node_hex"])//2)
    for field in out["records"][0]["bindings"]:
        print(hex(field["offset"]), hex(field["destination"]), field["node"], field["symbol"])
    print("PASS two builds, 601 placed bytes, 601 bit edits, 17 shifted destinations, shifted and short extents")
    if "--register" in sys.argv:
        register_storage()
