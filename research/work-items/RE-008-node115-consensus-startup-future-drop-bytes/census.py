"""RE-008 #3926. Compare the future drop probe with node #115 0x2ac2bf0 and 0x2ca66b0."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 201
# Window -> direct callee that drops the awaitee (a different copy per window).
WINDOWS = {0x2ac2bf0: 0x2ac2050, 0x2ca66b0: 0x2ca5a00}
UNWIND_RESUME = 0x63f0a50
# GOT slot -> (symbol stem, RELATIVE destination).
GOT = {0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
       0x64e7250: ("drop_slow", 0x5a8cdb0), 0x64e7220: ("drop_slow", 0x5a8eef0)}
STEM = "drop_in_place$LT$probe..y..$u7b$$u7b$closure$u7d$$u7d$$GT$"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def load(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def function(folder):
    found = []
    for path in sorted(folder.glob("probe.probe.*.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if STEM in sym.name and sym["st_size"]:
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                      and sec["sh_size"] == sym["st_size"] and sec.name == ".text."+sym.name, sym.name)
                found.append((obj, sym.name, sec))
    check(len(found) == 1, (folder, len(found)))
    return found[0]


def extract(folder):
    obj, name, sec = function(folder)
    body = sec.data()
    rows = []
    for r, label in cert.relocations(obj, sec):
        i = r["r_offset"]
        check(r["r_info_type"] in (4, 9) and r["r_addend"] == -4 and body[i:i+4] == bytes(4), label)
        rows.append(dict(offset=i, width=4, type=r["r_info_type"], addend=-4, symbol=label))
    return name, body, rows, links.frame_records(obj, name)


def state_offset(body):
    # `movzx eax, byte ptr [rdi + disp32]` after the three pushes and `mov rbx, rdi`.
    check(body[7:10] == bytes.fromhex("0fb687"), body[:16].hex())
    return struct.unpack_from("<i", body, 10)[0]


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "digest")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if info == 8}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    first = extract(folder/"first")
    check(first == extract(folder/"second"), "reproducibility")
    name, body, rows, frame = first
    print("symbol", name, len(body), cert.sha(body))
    check(len(body) == SIZE and state_offset(body) == 0x1102, "probe shape")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    records = []
    slots = {}
    for va, callee in WINDOWS.items():
        check(idx[va]["end"] == va+SIZE, hex(va))
        target = read(va, SIZE)
        ins = list(md.disasm(target, va))
        check(sum(x.size for x in ins) == SIZE, "decode")
        fields = sorted(x.address-va+x.size-4 for x in ins
                        if (x.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                            o.mem.base == capstone.x86.X86_REG_RIP for o in x.operands))
                        or (x.mnemonic == "call" and x.imm_size == 4))
        check(fields == [r["offset"] for r in rows], (hex(va), fields))
        placed = bytearray(body)
        out = []
        for r in rows:
            p, label = r["offset"], r["symbol"]
            dest = cert.destination(target, va, p)
            struct.pack_into("<i", placed, p, dest-va-p-4)
            if r["type"] == 9:
                stem, fn = GOT[dest]
                check(stem in label and relative[dest] == fn, (hex(va), label, hex(dest)))
                if stem == "drop_slow":
                    check(slots.setdefault(label, dest) == dest, ("drop_slow binding", label))
            elif label == "_Unwind_Resume":
                check(dest == UNWIND_RESUME, hex(dest))
            else:
                check(label.startswith(".text.") and "Big$u20$as$u20$core..ops..drop..Drop" in label
                      and dest == callee and callee in idx, (label, hex(dest)))
            out.append(dict(r, endpoint=hex(dest)))
            print("operand", hex(va), hex(p), r["type"], label, hex(dest))
        stats = cert.byte_progress.compare(body, target, out)
        print(hex(va), SIZE, cert.sha(body), cert.sha(target),
              {k: v for k, v in stats.items() if not isinstance(v, list)})
        check(bytes(placed) == target and stats["relocation_qualified"], "placement")
        cert.verify_frame(va, frame, read, idx[va])
        check(placed != target[:-1] and placed != target+b"\xcc", "boundaries")
        for i in range(SIZE):
            bad = bytearray(target)
            bad[i] ^= 1
            check(placed != bad, i)
        records.append(dict(start=va, end=va+SIZE, fde=idx[va], symbol=name, source_offset=0,
                            source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                            comparison=stats, relocations=out))
    # The two Arc fields bind to two different GOT slots in both windows.
    check(sorted(slots.values()) == [0x64e7220, 0x64e7250], slots)
    print("drop_slow bindings", {k: hex(v) for k, v in slots.items()})
    target = read(0x2ac2bf0, SIZE)
    for mode in ("vec", "nou16"):
        _, other, orows, _ = extract(folder/mode)
        masked = {r["offset"]+k for r in orows for k in range(4)}
        diff = len(other) != SIZE or any(a != b for i, (a, b) in enumerate(zip(other, target)) if i not in masked)
        check(diff, mode)
        print("control", mode, len(other), "state", hex(state_offset(other)), cert.sha(other))
    report = dict(target_sha256=SHA, records=records, lsda_hex=frame[2].hex())
    for file, raw in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/file).write_bytes(raw)
        check((HERE/file).read_bytes() == raw, file)
    print("PASS", len(records), "windows", SIZE*len(records), "B")


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    sys.path.insert(0, str(ROOT/"research/work-items/RE-008-node115-server-links"))
    import census as links  # noqa: E402  frame_records with LSDA
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
