"""Static RE-002 replay. Run from repo root with ordinary Python assertions."""
import bisect
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MODULE = "src/task/__internal/atomic_waker.rs"
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/futures-core/" + MODULE.encode()
NODE = Path("artifacts/node/115/hl-node")
READERS = (0x2e6b7d0, 0x2e99930)
LOC, GOT, PLT = 0x6410ad8, 0x64df830, 0x63f0a50
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return json.loads((HERE.parent / ("RE-002-" + name)).read_text())


def build(root, version, digest):
    source = (root / "atomic_waker.rs").read_bytes()
    assert sha(source) == digest
    assert source.splitlines()[310][67:].startswith(b"unwrap")
    subprocess.run(["rustc", "+1.95.0", "--edition=2018", "-O", "--crate-type",
                    "lib", "--emit=obj", "probe.rs", "-o", "probe.o"], cwd=root, check=True)
    with (root / "probe.o").open("rb") as stream:
        obj = ELFFile(stream)
        read = obj.get_section_by_name(".text.read_watch").data()
        lsda = obj.get_section_by_name(".gcc_except_table.read_watch").data()
        finish = obj.get_section_by_name(".text.finish").data()
        rel = obj.get_section_by_name(".rela.text.read_watch")
        syms = obj.get_section(rel["sh_link"])
        fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                   syms.get_symbol(r["r_info_sym"])) for r in rel.iter_relocations()]
        assert [(i, t, a) for i, t, a, _ in fields] == [(189, 2, -4), (195, 9, -4), (211, 4, -4)]
        location = obj.get_section(fields[0][3]["st_shndx"]).data()
        assert struct.unpack_from("<QII", location, 8) == (15, 311, 68)
        assert fields[1][3].name.endswith("option13unwrap_failed")
        assert fields[2][3].name == "_Unwind_Resume"
        assert len(read) == 215 and len(lsda) == 20
        print(version, digest, "read", read.hex(), "lsda", lsda.hex(),
              "finish[32:82]", finish[32:82].hex())
        return read, lsda, finish[32:82]


def compile_pair():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
        src = Path("src/net-utils/vendor/futures-core-0.3.34") / MODULE
        (root / "atomic_waker.rs").write_bytes(src.read_bytes())
        new = build(root, "0.3.34", "67d3e3177332e95696bc727420beadc1af44b5c96da78ac8f97f9f5bae4fb143")
        subprocess.run(["patch", "-s", "-F0", "atomic_waker.rs", HERE / "older.diff"],
                       cwd=root, check=True)
        old = build(root, "0.3.31", "0418206de25768f691944c81f61ccec2c362751e56757bf812385c8ef01081fe")
        assert old[:2] == new[:2]
        return *old, new[2]


def disp(data, off):
    return struct.unpack_from("<i", data, off)[0]


def diff(a, b):
    assert len(a) == len(b)
    return [i for i, x in enumerate(a) if x != b[i]]


def reader(start, body, source, table, expected):
    offsets = diff(body, source)
    assert all(any(k <= i < k+4 for k in (189, 195, 211)) for i in offsets)
    for k, dest in zip((189, 195, 211), (LOC, GOT, PLT)):
        assert start + k + 4 + disp(body, k) == dest
    assert table == expected
    # LPStart omitted, no type table, ULEB call-site encoding. Only drop has cleanup.
    assert table[:17] == bytes.fromhex("ffff010d 00780000 7803c70100 7b5c0000")
    return offsets


def registration(ins, start, end, panic):
    """Compare branch destinations by instruction index, retaining memory offsets."""
    seq = [i for a, i in ins.items() if start <= a < end]
    labels = {i.address: n for n, i in enumerate(seq)}
    labels.update({end: "continue", panic: "unwrap"})
    trace = []
    for i in seq:
        args = []
        for op in i.operands:
            if op.type == cs.CS_OP_IMM:
                value = labels[op.imm] if i.group(cs.CS_GRP_JUMP) else op.imm
            elif op.type == cs.CS_OP_MEM:
                assert not op.mem.index
                value = (op.mem.disp, i.reg_name(op.mem.base) if i.mnemonic == "call" else "base")
            else:
                value = "reg"
            args.append((op.type, op.size, value))
        trace.append((i.mnemonic, args))
    return trace


def main():
    binary = NODE.read_bytes()
    assert sha(binary) == DIGEST
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"]).decode().strip()
    print("RE-002 #115", DIGEST, compiler, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    inv = packet("node115-vendor-inventory/inventory.json")
    prov = packet("build-provenance/provenance-115.json")
    assert inv["target"]["sha256"] == prov["sha256"] == DIGEST
    row, = [r for r in inv["vendored"] if r["directory"] == "futures-core"]
    assert row["source_files"] == [MODULE] and row["version_in_path"] is None
    fact, = [f for f in prov["facts"] if f["value"] == {"dir": "futures-core", "version_in_path": None}]
    assert binary.count(b"z_vendor/futures-core/") == 1
    assert int(fact["evidence"]["file_offset"], 16) == binary.index(b"z_vendor/futures-core/")
    read, lsda, old, new = compile_pair()
    assert sha(read) == "612edb433eebfba4ba0e0ecabb20c99a87d6f774f9713e8967102ad6ff42d157"
    reference = registration({i.address: i for i in MD.disasm(read, 0)}, 18, 176, 186)
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        assert b"rustc version 1.95.0 (59807616e 2026-04-14)" in elf.get_section_by_name(".comment").data()
        text = elf.get_section_by_name(".text")
        base, code = text["sh_addr"], text.data()
        rels = {p: a for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
        plt = elf.get_section_by_name(".rela.plt")
        jump, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
        assert jump["r_info_type"] == 7
        assert elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"

        def data(va, n):
            off = next(elf.address_offsets(va, n))
            return binary[off:off+n]

        assert data(rels[LOC], 86) == PATH
        assert struct.unpack("<QII", data(LOC+8, 16)) == (86, 311, 68)
        assert rels[GOT] == 0x1680c10
        assert data(PLT, 2) == b"\xff\x25" and PLT+6+disp(data(PLT, 6), 2) == 0x64ee178
        print("Location", hex(LOC), hex(rels[LOC]), PATH.decode(), "311:68",
              "GOT", hex(GOT), hex(rels[GOT]), "PLT", hex(PLT), "_Unwind_Resume")
        index = {}
        with open("work/index/node-115-fde.tsv") as rows:
            next(rows)
            for line in rows:
                parts = line.split("\t")
                index[int(parts[0], 16)] = (int(parts[1], 16), int(parts[4], 16))
        starts = sorted(index)

        def frame(start):
            end, fde = index[start]
            raw = data(fde, 21)
            assert fde+8+disp(raw, 8) == start and disp(raw, 12) == end-start
            body = data(start, end-start)
            ins = {i.address: i for i in MD.disasm(body, start)}
            assert sum(i.size for i in ins.values()) == len(body)
            return body, ins, raw

        panic, _, _ = frame(rels[GOT])
        assert panic[7:10] == b"\x48\x8d\x3d" and panic[14:19] == b"\xbe+\0\0\0"
        assert data(rels[GOT]+14+disp(panic, 10), 43) == b"called `Option::unwrap()` on a `None` value"
        hits = []
        for m in re.finditer(b"\x48\x8d\x3d", code):
            ip = base + m.start()
            if ip+7+disp(code, m.start()+3) != LOC:
                continue
            start = starts[bisect.bisect_right(starts, ip)-1]
            body, ins, raw = frame(start)
            edges = [i.address for i in ins.values() if i.mnemonic == "je" and i.operands[0].imm == ip]
            assert edges and ins[ip].mnemonic == "lea" and ins[ip+7].mnemonic == "call"
            assert data(ip+7, 2) == b"\xff\x15" and ip+13+ins[ip+7].disp == GOT
            print("fde", hex(start), len(body), "je", hex(edges[0]), "lea", hex(ip))
            hits.append(start)
            if start in (0x14fc040, 0x14fc520):
                first = {0x14fc040: 0x14fc26c, 0x14fc520: 0x14fc74a}[start]
                last = first + 162
                assert first in ins and last in ins
                assert registration(ins, first, last, ip) == reference
                print("registration CFG", hex(first), hex(last), len(reference), "instructions")
            if start in READERS:
                assert raw[16] == 4
                addr = index[start][1]+17+disp(raw, 17)
                table = data(addr, 20)
                offsets = reader(start, body, read, table, lsda)
                print("reader raw differences", offsets, "LSDA", hex(addr), table.hex())
                for k in (18, 189, 195, 211, 215+6):
                    bad = bytearray(body+table)
                    bad[k] ^= 1
                    try:
                        reader(start, bad[:215], read, bad[215:], lsda)
                    except AssertionError:
                        continue
                    raise AssertionError(("accepted corruption", k))
        assert len(set(hits)) == len(hits) == 14 and set(READERS) <= set(hits)
        records = packet("node115-tokio-h2-atomic-waker/records.json")["records"]
        cleanups = [r for r in records if r["length"] == 398]
        assert len(cleanups) == 15
        for r in cleanups:
            start = r["start"]
            body, ins, _ = frame(start)
            assert sha(body) == r["target_body_sha256"]
            loop = body[96:146]
            assert loop == old and diff(loop, new) == list(range(36, 42))
            assert ins[start+109].operands[0].imm == start+96
            assert all(ins[start+k].operands[0].imm == start+146 for k in (114, 141))
            assert ins[start+143].mnemonic == "call"
            print("wake", hex(start+96), "0.3.31 50/50 0.3.34 44/50", loop[36:42].hex())
    print("PASS 14 location edges, 2 receiver bindings, 10 corruptions rejected, 15 wake loops")


if __name__ == "__main__":
    main()
