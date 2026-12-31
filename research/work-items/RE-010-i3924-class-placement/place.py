"""RE-010 #3924. Replay ET_REL for the class gates' shared lookup graph."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-010-i3924-class-lookup-chain")
import verify as chain
from verify import require


def word(data, at):
    return struct.unpack_from("<i", data, at)[0]


def match(node, target, folder):
    compact, _, names = chain.build(folder, False)
    definitions = {}
    for path in folder.glob("cg.cg.*.rcgu.o"):
        obj = chain.unwind.Object(path.read_bytes())
        for syms, sec, off, size in obj.functions():
            for pc, name in names.items():
                if name in syms:
                    require(pc not in definitions and not off and size == len(obj.section(sec)), "FUNC")
                    definitions[pc] = obj, sec

    def get(section):
        s = target.get_section_by_name(section)
        return s["sh_addr"], s.data()

    got, got_data = get(".got")
    rb, ro = get(".rodata")
    db, dyn = get(".rela.dyn")
    hb, hdr = get(".eh_frame_hdr")
    require(hdr[:4] == bytes([1, 27, 3, 59]) and len(hdr) == 12+8*word(hdr, 8), "header")
    index = {hb+word(hdr, i): i for i in range(12, len(hdr), 8)}
    relas = list(struct.iter_unpack("<QQq", dyn))
    blocks, locations, imports, fields, frames = {}, [], {}, [], []
    counts = Counter()

    def add(va, data, group):
        if va in blocks:
            require(blocks[va] == data, "inconsistent sharing")
            return
        blocks[va] = data
        counts[group] += len(data)

    def dynamic(va, dest):
        i, = [i for i, row in enumerate(relas) if row[0] == va]
        add(db+24*i, struct.pack("<QQq", va, 8, dest), "relative")

    # No text operand is used to pick a GOT slot.
    for _, (suffix, dest) in chain.SLOTS.items():
        slot, = [a for a, k, v in relas if k == 8 and v == dest
                 and got <= a <= got+len(got_data)-8]
        require(dest in node.fdes, "panic FDE")
        imports[suffix] = slot
        dynamic(slot, dest)
        add(slot, bytes(8), "got")

    for pc, (_, n, _, refs) in chain.FDE.items():
        obj, sec = definitions[pc]
        source = obj.section(sec)
        fields_in = obj.relocations(sec)
        require(len(source) == n and fields_in.keys() == refs.keys(), "extent/sites")
        old, new = bytearray(source), bytearray(source)
        for off, (kind, sym, delta) in sorted(fields_in.items()):
            key, _, data_sec, value, _ = obj.syms[sym]
            name = obj.text(key)
            require(delta == -4 and not value and not word(source, off), "addend")
            if kind == 4:
                va, = [addr for addr, label in names.items() if label == name]
            elif kind == 9:
                va, = [addr for suffix, addr in imports.items() if name.endswith(suffix)]
            else:
                require(kind == 2, "relocation type")
                rec = obj.section(data_sec)
                zero, length, line, col = struct.unpack("<QQII", rec)
                (pos, (typ, sym, extra)), = obj.relocations(data_sec).items()
                require((zero, pos, typ, extra) == (0, 0, 1, 0), "absolute file reference")
                _, _, file_sec, start, _ = obj.syms[sym]
                path = obj.section(file_sec)[start:start+length+1]
                require(len(path) == length+1 and path[-1] == 0 and ro.count(path) == 1, "path")
                addr = rb + ro.index(path)
                va, = [k for k, (_, suffix, row, column) in chain.LOC.items()
                       if (row, column) == (line, col) and path[:-1].endswith(suffix)]
                add(va, rec, "location")
                add(addr, path, "filename")
                dynamic(va, addr)
                locations.append([va, addr, path[:-1].decode(), line, col])
            require(va == refs[off], "binding")
            compact_va = chain.ADD+8 if va == chain.BOUNDS else va
            for out, dest in ((old, compact_va), (new, va)):
                struct.pack_into("<i", out, off, dest+delta-pc-off)
            fields.append([pc+off, kind, name, delta, compact_va, va])
        require(old == chain.read(compact, pc, n), "LLD replay")
        add(pc, bytes(new), "text")

        # Anchor the frame run with the preceding index row and record size.
        i = index[pc]
        prev = hb+word(hdr, i-4)
        before = node._record_bytes(prev)
        require(prev+8+word(before, 8) == hb+word(hdr, i-8), "previous frame")
        va = prev+len(before)
        cie = prev+4-word(before, 4)
        require((sec, 0) in obj.frame_places(), "frame relocation")
        sh, a, b, (common, _), base = obj._sites[sec, 0]
        frame = bytearray(obj.section(sh)[a:b])
        require(word(frame, 4) == a+4-base and word(frame, 12) == n, "object FDE")
        require(obj.place(obj.relocations(sh)[a+8]) == (sec, 0) and not word(frame, 8), "PC")
        struct.pack_into("<Ii", frame, 4, va+4-cie, pc-va-8)
        add(cie, common, "cie")
        add(va, bytes(frame), "fde")
        add(hb+i, struct.pack("<ii", pc-hb, va-hb), "index")
        require(va+len(frame) == hb+word(hdr, i+12), "next FDE")
        frames.append([pc, prev, va, len(frame), cie, hb+i])

    require(Counter(row[1] for row in fields) == {2:5, 4:3, 9:5}, "RELA census")
    require([r[0] for r in fields if r[-2] != r[-1]] == [chain.GET+209, chain.FIND+299], "residuals")
    require(counts == dict(text=1363, location=120, filename=191, relative=168,
                           got=16, cie=24, fde=172, index=32), "totals")
    end = mutations = 0
    for va, raw in sorted(blocks.items()):
        require(va >= end, "overlap")
        end = va+len(raw)
        seg, = [s for s in target.iter_segments() if s["p_type"] == "PT_LOAD"
                and s["p_vaddr"] <= va and end <= s["p_vaddr"]+s["p_filesz"]]
        pos = va-seg["p_vaddr"]+seg["p_offset"]
        actual = node.data[pos:pos+len(raw)]
        require(actual == raw, f"raw mismatch at {va:#x}")
        for j in range(len(raw)):
            changed = bytearray(raw)
            changed[j] ^= 1
            require(changed != actual, "mutation")
            mutations += 1
    return dict(target=chain.SHA, counts=dict(counts), fields=fields, locations=locations,
                frames=frames, mutations=mutations,
                blocks={hex(k): v.hex() for k, v in sorted(blocks.items())})


def main():
    node = chain.unwind.load_target()
    require(hashlib.sha256(node.data).hexdigest() == chain.SHA, "digest")
    target = ELFFile(io.BytesIO(node.data))
    results = []
    for _ in range(2):
        with TemporaryDirectory(dir="work") as tmp:
            results.append(match(node, target, Path(tmp).resolve()))
    first, second = results
    require(first == second, "second build")
    raw = json.dumps(first, indent=2, sort_keys=True) + "\n"
    out = HERE / "placement.json"
    if sys.argv[1:] == ["--write"]:
        out.write_text(raw)
    require(out.read_text() == raw, "saved comparison")
    print("RE-010 #3924 node #115", chain.SHA)
    print("Raw bytes", first["counts"])
    print("Two builds, 13 text fields,", first["mutations"], "single-byte changes rejected each")


if __name__ == "__main__":
    main()
