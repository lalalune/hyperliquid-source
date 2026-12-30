"""Compare full compiler sections before and after RELA placement."""
import hashlib
import json
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(HERE.parents[2])
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
# Object symbol fragments and expected #115 destination VAs or GOT slots.
ROLES = {
    "_rjem_malloc": 0x64df480, "11collect_str": 0x2506050,
    "format_escaped_str_contents": 0x25bf330, "to_hex_raw": 0x64e4d08,
    "ConsensusError$GT$9serialize": 0x25fbb90, "_rjem_sdallocx": 0x64df4a0,
    "drop_in_place$LT$std..io..error..Error": 0x25f9bf0,
    "extend_from_slice": 0x2317660, "Liner4text": 0x64e0018,
    "do_reserve_and_handle": 0x231e050, "handle_error": 0x64df498,
    "_Unwind_Resume": 0x63f0a50, "close-array": 0x5f1456,
}
CASES = [
    ("remote", 0x25ed1c0, 1578, 0x2e098e0, 0x2e0d31b, 0x2e0d166, 0x2e0d17b, b"add_rpc_tx", 32),
    ("local", 0x25eeb10, 1581, 0x2e1a120, 0x2e1a92b, 0x2e1a74d, 0x2e1a768, b"add_tx", 20),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, addr, size):
    elf.stream.seek(next(elf.address_offsets(addr)))
    return elf.stream.read(size)


def decode(data, addr):
    ops = list(MD.disasm(data, addr))
    assert sum(i.size for i in ops) == len(data)
    return ops


def functions(elf):
    return {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}


def section(folder, name):
    for path in folder.glob("hl.node.*.o"):
        obj = ELFFile(path.open("rb"))
        symbol = functions(obj).get(name)
        if symbol:
            sec = obj.get_section(symbol["st_shndx"])
            assert symbol["st_value"] == 0 and symbol["st_size"] == sec.data_size
            return obj, sec
    raise ValueError(name)


def place(raw, start, rows):
    result = bytearray(raw)
    for r in rows:
        off = r["offset"]
        if result[off:off+4] != bytes(4):
            return None
        struct.pack_into("<i", result, off, r["destination"] - start - off - 4)
    return result


import re


def comparison_key(obj):
    # Metadata salts may differ between two otherwise identical rustc builds.
    if isinstance(obj, list):
        return [comparison_key(v) for v in obj]
    if not isinstance(obj, dict):
        return obj
    result = {k: comparison_key(v) for k, v in obj.items()}
    if "symbol" in obj:
        name = re.sub(r"17h[0-9a-f]{16}E(?=\.llvm\.|$)", "17hE", obj["symbol"])
        name = re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)
        result["symbol"] = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)
    return result


def compare(folder, save=False):
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    path = Path("artifacts/node/115/hl-node")
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != SHA:
            raise ValueError("wrong node")
    print("RE-008 #3926", SHA, "python3 -B", REL/"build.py")
    target = ELFFile(path.open("rb"))
    app = ELFFile((folder/"hl").open("rb"))
    funcs = functions(app)
    symbols = list(app.get_section_by_name(".symtab").iter_symbols())
    fdes = {}
    for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        a, _, size, sec, fde, *_ = line.split()
        if sec == ".text":
            fdes[int(a, 16)] = (int(size), int(fde, 16))
    windows, records, blob = [], [], bytearray()
    for tag, start, n, caller, site, label, status, key, width in CASES:
        for addr in (caller, start, 0x25fbb90):
            size, fde = fdes[addr]
            delta, extent = struct.unpack("<iI", read(target, fde+8, 8))
            assert (fde+8+delta, extent) == (addr, size)
        assert fdes[start][0] == n and fdes[0x25fbb90][0] == 10646
        parent = decode(read(target, caller, fdes[caller][0]), caller)
        idx = {i.address: j for j, i in enumerate(parent)}
        call = parent[idx[site]]
        assert call.mnemonic == "call" and call.operands[0].imm == start
        for pos, text in ((label, key), (status, b"err")):
            lea, store, length = parent[idx[pos]:idx[pos]+3]
            assert lea.mnemonic == "lea" and store.mnemonic == length.mnemonic == "mov"
            assert length.operands[1].imm == len(text)
            assert read(target, pos+lea.size+lea.disp, len(text)) == text
        goal = read(target, start, n)
        ops = decode(goal, start)
        widths = [i.operands[1].imm for i in ops if i.mnemonic == "mov"
                  and i.op_str.startswith("ecx, 0x")]
        assert widths == [32, width], widths
        error_off = 112 if width == 32 else 104
        assert any(i.op_str == f"r15, qword ptr [r15 + {error_off:#x}]" for i in ops)
        print(tag, key.decode(), "err", hex(site), call.bytes.hex(), hex(start), n, widths, error_off)
        root, = [sym for name, sym in funcs.items() if "reject_"+tag+"17h" in name]
        pc = root["st_value"]
        jump, = decode(read(app, pc, root["st_size"]), pc)
        assert jump.mnemonic == "jmp"
        dest = jump.operands[0].imm
        name, = [k for k,v in funcs.items() if "records3put" in k and v["st_value"] == dest]
        obj, sec = section(folder, name)
        raw = sec.data()
        assert len(raw) == funcs[name]["st_size"] == n, (tag, len(raw))
        linked = read(app, dest, n)
        symtab = obj.get_section_by_name(".symtab")
        fields = {i.address-start+i.size-4: i for i in ops if i.mnemonic in ("call","lea")}
        rows = []
        for rela in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
            off, kind = rela["r_offset"], rela["r_info_type"]
            assert rela["r_addend"] == -4
            sym = symtab.get_symbol(rela["r_info_sym"])
            symbol = sym.name or obj.get_section(sym["st_shndx"]).name
            i = fields[off]
            if kind == 2:
                assert i.mnemonic == "lea" and obj.get_section(sym["st_shndx"]).data() == b"]"
                role = "close-array"
                assert read(target, ROLES[role], 1) == b"]"
            else:
                assert i.mnemonic == "call" and (kind, i.bytes[0]) in [(4, 232), (9, 255)]
                role, = [k for k in ROLES if k in symbol]
            endpoint = ROLES[role]
            assert i.address+i.size+struct.unpack("<i", i.bytes[-4:])[0] == endpoint
            rows.append(dict(offset=off, width=4, kind=kind, addend=-4,
                             role=role, destination=endpoint))
        assert len(rows) == 35
        assert place(raw, start, rows) == goal
        # Linked layout is independent of the captured image.
        fixed = set(range(n))
        for r in rows:
            off = r["offset"]
            fixed.difference_update(range(off, off+4))
            edge = dest + off + 4 + struct.unpack_from("<i", linked, off)[0]
            if r["kind"] == 2:
                assert read(app, edge, 1) == b"]"
            if r["kind"] == 4 and r["role"] != "_Unwind_Resume":
                assert any(v["st_value"] == edge and r["role"] in v.name for v in symbols), r
        assert all(raw[j] == linked[j] for j in fixed)
        assert len(fixed) == n-140
        assert all(place(raw[:j]+bytes([raw[j]^1])+raw[j+1:], start, rows) != goal
                   for j in range(n))
        assert place(raw[:-1], start, rows) != goal and place(raw+b"\0", start, rows) != goal
        wrong = [dict(r, destination=0x25fba40) if r["destination"] == 0x25fbb90 else r for r in rows]
        assert place(raw, start, wrong) != goal
        print("object", sha(raw), "target", sha(goal))
        print("raw", sum(x == y for x,y in zip(raw, goal)), "fixed", n-4*len(rows),
              "placed", n, "flips rejected", n, "short/long/wrong error rejected")
        print("fields", " ".join(f'{r["offset"]:x}/{r["kind"]}->{r["destination"]:x}' for r in rows))
        evidence = str(REL/"records.json")
        windows.append(dict(id=f"node115-re008-rejection-{start:x}", target="node115",
            component="consensus", start=start, end=start+n,
            label=f"Mempool {key.decode()} rejection report with borrowed consensus error",
            target_body_sha256=sha(goal), source=dict(path=str(REL/"bodies.bin"), encoding="binary",
                offset=len(blob), length=n, body_sha256=sha(raw)),
            source_kind="Rust 1.95.0 ThinLTO first-party mempool rejection report",
            boundary_basis="Complete #115 FDE, producer E8, object section and linked STT_FUNC",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records",len(records),"relocations"])))
        records.append(dict(start=start, symbol=name, relocations=rows))
        blob.extend(raw)
    for record, window in zip(records, windows, strict=True):
        assert record["start"] == window["start"]
        record.update(end=window["end"], source_offset=window["source"]["offset"],
                      source_body_sha256=window["source"]["body_sha256"])

    outputs = {"bodies.bin":blob, "records.json":dict(sha256=SHA, records=records),
               "candidates.json":dict(schema_version=1, windows=windows)}
    for name, data in outputs.items():
        if isinstance(data, dict):
            data = (json.dumps(data, indent=2)+"\n").encode()
        if save:
            (HERE/name).write_bytes(data)
        else:
            if name == "records.json":
                Path("work/m-consensus-a-rebuilt.json").write_bytes(data)
                expected = json.loads((HERE / name).read_bytes())
                assert comparison_key(expected) == comparison_key(json.loads(data)), name
            else:
                assert data == (HERE/name).read_bytes(), name
