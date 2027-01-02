"""RE-001 #3929. Static gossip record producers and foundation writer comparisons."""
import csv
import io
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
load = runpy.run_path(str(ITEMS/"RE-008-node115-clocked-consensus-records/census.py"))["load"]
cert = load("listener-certificates", "compare.py")
event = load("event-writer", "census.py")
row = load("event-json-row", "census.py")
from vaults_registry_i3925 import load as windows, upsert_windows

ROWS = {
    0x2d4cea0: ("evm_kvs", 0x25f65e0, b"successfully sent evm kvs",
                [(0x2accee0, 0x2acea76, 0x2aceab5), (0x2ad0db0, 0x2ad2a7f, 0x2ad2abb)]),
    0x2d4de70: ("abci_state", 0x25ef140, b"successfully sent abci_state",
                [(0x2accee0, 0x2acefe5, 0x2acf032), (0x2ad0db0, 0x2ad2fb8, 0x2ad3005)]),
    0x2d4ebd0: ("no_quorum", 0x25ec3d0, b"closing gossip stream because no quorum yet",
                [(0x2ad0db0, 0x2ad1d1d, 0x2ad1d5a)]),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(folder):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    if not (cert.sha(data) == cert.SHA):
        raise AssertionError()
    print("Linux x86-64 #115", cert.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    def decode(a):
        end = idx[a]["end"]
        if not (text["sh_addr"] <= a < end <= text["sh_addr"]+text["sh_size"]):
            raise AssertionError()
        ins = {i.address: i for i in MD.disasm(read(a, end-a), a)}
        if not (sum(i.size for i in ins.values()) == end-a):
            raise AssertionError()
        return ins

    dyn = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    if not (event.SLOTS.items() <= dyn.items()):
        raise AssertionError()
    stub = read(cert.RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == cert.destination(stub, cert.RESUME, 2)]
    if not (stub[:2] == b"\xff\x25" and imp["r_info_type"] == 7):
        raise AssertionError()
    if not (elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    ledger = ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}

    def compare(sub):
        funcs = row.functions(folder/sub)
        records, blob, puts = [], b"", set()
        for a, (name, put, key, sites) in ROWS.items():
            callers = []
            for start, pc, call in sites:
                ops = decode(start)
                va = pc+7+ops[pc].disp
                if not (ops[pc].mnemonic == "lea" and "rip" in ops[pc].op_str and read(va, len(key)) == key):
                    raise AssertionError()
                store = ops[pc+7]
                args = [i for site, i in ops.items() if pc < site < call]
                if not (store.op_str.endswith(", "+ops[pc].op_str.split(",")[0])):
                    raise AssertionError()
                if not (args[1].operands[1].imm == len(key)):
                    raise AssertionError()
                base = store.operands[0].mem.disp
                layout = [(i.operands[0].mem.disp-base, i.operands[0].size) for i in args
                          if i.mnemonic in ("mov", "movsd") and i.operands[0].type == capstone.CS_OP_MEM]
                if not (layout == [(0, 8), (8, 8), (16, 4)]+([(20, 1)] if name == "abci_state" else [])+[(24, 8)]):
                    raise AssertionError()
                if not (args[-2].op_str == f"rdx, [rsp + {base:#x}]"):
                    raise AssertionError()
                if not (ops[call].mnemonic == "call" and ops[call].op_str == hex(a)):
                    raise AssertionError()
                callers.append(dict(parent=start, end=idx[start]["end"], label=key.decode(), address=va,
                                    site=pc, call=call, layout=layout, raw=read(pc, call+5-pc).hex()))
            child = decode(put)
            calls = [i.operands[0].imm for i in child.values()
                     if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM]
            if not (calls[:3] == [0x2506050, 0x25bf330, 0x26a71c0] and 0x14c37f0 in calls):
                raise AssertionError()
            if not ((0x2774670 in calls) == (name != "no_quorum")):
                raise AssertionError()
            if not ((0x25fba40 in calls) == (name == "no_quorum")):
                raise AssertionError()
            literals = [i.address+i.size+i.disp for i in child.values() if i.mnemonic == "lea" and "rip" in i.op_str]
            if name == "abci_state":
                if not (literals == [0x459fd8, 0x5f144d]):
                    raise AssertionError()
                if not (read(literals[0], 4) == b"true" and read(literals[1], 5) == b"false"):
                    raise AssertionError()
            obj, section = funcs[name]
            b = section.data()
            if not (len(b) == 522 and idx[a]["end"] == a+522 and int(scope[hex(a)][1], 16) == a+522):
                raise AssertionError()
            raw = read(a, len(b))
            placed = bytearray(b)
            fields = [i.address+i.size-4-a for i in decode(a).values() if i.mnemonic == "call" or "rip" in i.op_str]
            roles = list(event.EDGES.values())[:10]+[(cert.RESUME, "_Unwind_Resume")]
            roles[4] = (0x2df6940, roles[4][1])
            roles[5] = (put, roles[5][1])
            refs = []
            for off, (dest, stem), (rel, sym) in zip(fields, roles, cert.relocations(obj, section), strict=True):
                k = 9 if dest in event.SLOTS else 4
                if not (stem in sym and rel["r_info_type"] == k and rel["r_addend"] == -4):
                    raise AssertionError()
                if not (off == rel["r_offset"] and b[off:off+4] == bytes(4)):
                    raise AssertionError()
                if not (cert.destination(raw, a, off) == dest):
                    raise AssertionError()
                struct.pack_into("<i", placed, off, dest-a-off-4)
                refs.append(dict(offset=off, width=4, kind=k, addend=-4, symbol=sym, dest=dest))
            if not (placed == raw and placed != raw[:-1] and placed != raw+b"\0"):
                raise AssertionError()
            stats = cert.byte_progress.compare(b, raw, refs)
            if not (stats["relocation_qualified"]):
                raise AssertionError()
            for j in range(len(raw)):
                bad = bytearray(raw)
                bad[j] ^= 1
                if not (bad != placed):
                    raise AssertionError()
            for _, other, _, _ in ROWS.values():
                if other != put:
                    bad = bytearray(raw)
                    off = refs[5]["offset"]
                    struct.pack_into("<i", bad, off, other-a-off-4)
                    if not (cert.byte_progress.compare(b, bad, refs)["relocation_qualified"] and bad != placed):
                        raise AssertionError()
            cert.verify_frame(a, cert.frame_records(obj, name), read, idx[a])
            put_name = refs[5]["symbol"].removeprefix(".text.")
            puts.add(put_name)
            model = funcs[put_name][1].data()
            target = read(put, idx[put]["end"]-put)
            print(hex(a), name, stats["raw_equal_bytes"], "raw,", stats["equal_non_relocation_bytes"],
                  "stable, put", hex(put), len(model), "vs", len(target))
            records.append(dict(start=a, end=a+len(b), fde=idx[a], callers=callers, symbol=name,
                                source_offset=len(blob), source_body_sha256=cert.sha(b),
                                target_body_sha256=cert.sha(raw), target_hex=raw.hex(), comparison=stats,
                                relocations=refs, put=dict(start=put, calls=calls, literals=literals,
                                target_length=len(target), source_length=len(model),
                                target_sha256=cert.sha(target), source_sha256=cert.sha(model))))
            blob += b
        if not (len(puts) == 3):
            raise AssertionError()
        return blob, dict(target_sha256=cert.SHA, slots=event.SLOTS, records=records)

    blob, doc = compare("first")
    if not ((blob, doc) == compare("second")):
        raise AssertionError()
    control = row.functions(folder/"control")
    for name, *_ in ROWS.values():
        if not (control[name][1].data_size == 516):
            raise AssertionError()
    print("Two builds agree. Three borrowed controls 516 B. Six row swaps rejected.")
    return blob, doc


if __name__ == "__main__":
    if not (__debug__ and sys.argv[2:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    blob, doc = check(Path(sys.argv[1]))
    path = HERE/"comparison.json"
    files = {path: (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": blob}
    for p, b in files.items():
        if sys.argv[2:]:
            p.write_bytes(b)
        if not (p.read_bytes() == b):
            raise AssertionError()
        print(cert.sha(b), p.name)
    if sys.argv[2:] == ["--register"]:
        if not (HERE.parent == ITEMS):
            raise AssertionError()
        existing = windows()["windows"]
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-gossip-writers-{a:x}"
            for w in existing:
                if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                    if not (w["id"] == key):
                        raise AssertionError()
            delta.append(dict(id=key, target="node115", component="foundation", start=a, end=r["end"],
                              label=f"Clocked gossip writer for {ROWS[a][2].decode()} ({a:#x})",
                              source_kind="Rust 1.95.0 ThinLTO clocked writer over owned event payload",
                              evidence=str(path), boundary_basis="Full FDE, caller label, STT_FUNC, CFI and LSDA",
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=r["source_offset"],
                                          length=522, body_sha256=r["source_body_sha256"]),
                              target_body_sha256=r["target_body_sha256"],
                              relocations=dict(path=str(path), pointer=["records", i, "relocations"])))
        upsert_windows(delta, shard="research/byte-windows/fp-foundation.json",
                       evidence={str(p): cert.sha(b) for p, b in files.items()})
