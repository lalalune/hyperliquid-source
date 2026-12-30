"""RE-007. Place the two Rayon objects with independent #115 bindings. MIT."""
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
import capstone

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v


def check(ok, message):
    if not ok:
        raise ValueError(message)


def imports(t):
    with v.TARGET.open("rb") as f:
        elf = ELFFile(f)
        wanted = {0x64df508: (6, "memcpy", 0), 0x64df4a0: (8, "", 0x635de30),
                  0x64ee178: (7, "_Unwind_Resume", 0)}
        found = {}
        for name in (".rela.dyn", ".rela.plt"):
            section = elf.get_section_by_name(name)
            symbols = elf.get_section(section["sh_link"])
            for r in section.iter_relocations():
                p = r["r_offset"]
                if p in wanted:
                    check(p not in found, "duplicate relocation")
                    found[p] = (r["r_info_type"], symbols.get_symbol(r["r_info_sym"]).name,
                                r["r_addend"])
        check(found == wanted, "imports")
        plt = elf.get_section_by_name(".plt")
        pos = 0x63f0a50 - plt["sh_addr"]
        stub = plt.data()[pos:pos+6]
        check(stub[:2] == b"\xff\x25" and
              0x63f0a56 + struct.unpack("<i", stub[2:])[0] == 0x64ee178, "PLT")
    check(t.fde_extent(0x635de30) == 165, "allocator")
    return dict(relocations=found, plt=stub.hex())


def anchors(t):
    selected = {}
    for path in ("byte-windows.json", "byte-windows/dep-rust-alloc-01.json",
                 "byte-windows/dep-rust-alloc-02.json"):
        for w in json.loads((v.ROOT/"research"/path).read_text(encoding="utf-8"))["windows"]:
            a = w["start"]
            if a in (0x442db80, 0x35c3200, 0x3beb390, 0x43bd910):
                size = t.fde_extent(a)
                check(w["end"] == a+size and
                      v.sha(t.read(a, size)) == w["target_body_sha256"], "registered body")
                selected[hex(a)] = [size, w["target_body_sha256"]]
    check(len(selected) == 4, "missing anchors")
    return selected


bindings = {"15margin_deficits": (4, 0x3beb390), "12consume_iter": (4, 0x35c3200),
            "21do_reserve_and_handle": (4, 0x43bd910), "_Unwind_Resume": (4, 0x63f0a50),
            "_rjem_sdallocx": (9, 0x64df4a0), "memcpy": (9, 0x64df508)}


def place(t, name, start, build=None):
    packet = here.parent.with_name("RE-007-node115-risk-deficit-" + name)
    raw = (packet/"bodies.bin").read_bytes()
    record, = json.loads((packet/"records.json").read_text(encoding="utf-8"))["records"]
    rows = record["relocations"]
    check(v.sha(raw) == record["source_body_sha256"] and
          len(raw) == t.fde_extent(start), "source")
    if build:
        funcs = {}
        for obj in (build/"release/deps").glob("recon-*.recon.*-cgu.*.rcgu.o"):
            funcs.update(v.functions(obj.read_bytes()))
        item, = json.loads((packet/"packet.json").read_text(encoding="utf-8"))["windows"]
        body, fresh = v.pick(funcs, item)
        check(body == raw and v.strip(fresh) == v.strip(rows), "rebuild")
        rows = fresh
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = {i.address+i.size-4: i for i in md.disasm(raw, 0) if i.mnemonic == "call"}
    edges = []
    for r in rows:
        key, = [k for k in bindings if k in r["symbol"]]
        kind, dest = bindings[key]
        off = r["offset"]
        ins = calls.pop(off)
        check(ins.bytes[:-4] == (b"\xe8" if kind == 4 else b"\xff\x15") and
              (r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "operand")
        edges.append((off, kind, key, dest))
    check(not calls, "unbound call")

    def emit(shift=None):
        out = bytearray(raw)
        for off, _, _, dest in edges:
            struct.pack_into("<i", out, off, dest + (shift == off) - 4 - start - off)
        return out

    out = emit()
    target = t.read(start, len(raw))
    check(out == target, "placement")
    for off, *_ in edges:
        check(emit(off) != target, "shift")
    for i in range(len(out)):
        damaged = out.copy()
        damaged[i] ^= 1
        check(damaged != target, "mutation")
    return dict(start=hex(start), edges=edges, raw=raw.hex(), placed=out.hex(), target=target.hex(),
                before=sum(a == b for a,b in zip(raw,target)), after=len(out),
                rejected_shifts=len(edges), rejected_flips=len(out))


if __name__ == "__main__":
    t = v.Target()
    report = dict(target=v.TARGET_SHA256, imports=imports(t), anchors=anchors(t))
    for name, a in (("consume", 0x442db80), ("collect", 0x35c3200)):
        report[name] = place(t, name, a)
        for prefix in sys.argv[1:]:
            check(report[name] == place(t, name, a, Path(prefix + name)), "build drift")
    print(json.dumps(report, indent=2, sort_keys=True))
