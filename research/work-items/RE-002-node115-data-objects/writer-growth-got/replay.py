"""Resolve RawVec's GOT from the writer build and registered symbol placements."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
peer = runpy.run_path(str(HERE.parent/"shared-string-writers/replay.py"))
prior, shared, run = (peer[k] for k in ("prior", "shared", "run"))
sha = shared["sha"]
SLOTS = dict(_rjem_malloc=0x64df480, handle_error=0x64df498, _rjem_sdallocx=0x64df4a0,
             _rjem_rallocx=0x64df580, _rjem_realloc=0x64df588, _rjem_mallocx=0x64df590)


def placements(c, slots):
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8"))["windows"]
    found = {}
    for key in slots:
        [w] = [w for w in windows if w["label"].split()[-1].endswith(key)
               and w["raw_equal"] and w["target"] == "node115"]
        assert sha(c.read(".text", w["start"], w["bytes"])) == w["target_body_sha256"]
        found[key] = w
    return found


def link(obj, symbols, base):
    # Non-absolute symbol assignments retain the PIE load bias in each GOT entry.
    script = "SECTIONS { . = 0x10000; .text : { *(.text*) }\n"
    for i, (name, addr) in enumerate(sorted(symbols.items(), key=lambda x: x[1])):
        script += f".dest{i} {addr:#x} : {{ {name} = .; }}\n"
    script += f".got {base:#x} : {{ *(.got) }} }}"
    tmp = obj.parent
    (tmp/"layout").write_text(script, encoding="utf-8")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    out = tmp/"got.so"
    run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "-z", "norelro", "--no-relax",
        "-T", tmp/"layout", obj, "-o", out)
    image = out.read_bytes()
    h = shared["sections"](image)
    assert h[".got"][0] == base
    _, off, size = h[".rela.dyn"]
    records = {}
    for i in range(off, off+size, 24):
        slot, kind, dest = struct.unpack_from("<QQq", image, i)
        if kind == 8:
            assert base <= slot < base+h[".got"][2]
            j = h[".got"][1]+slot-base
            records[dest] = (slot, image[j:j+8], image[i:i+24])
    return records


def reconstruct(obj, slots, found):
    undefined = run("nm", "-u", obj).splitlines()
    symbols = {}
    for key in slots:
        [name] = [line.split()[-1] for line in undefined if line.endswith(key)]
        symbols[name] = found[key]["start"]
    base = 0x6500000
    first = link(obj, symbols, base)
    result = {}
    for key, slot in slots.items():
        dest = found[key]["start"]
        origin = slot-(first[dest][0]-base)
        actual, got, rela = link(obj, symbols, origin)[dest]
        assert actual == slot
        [name] = [n for n in symbols if symbols[n] == dest]
        bad = link(obj, {**symbols, name: dest+1}, origin)[dest+1]
        assert bad[:2] == (actual, got) and bad[2] != rela
        result[key] = dict(symbol=name, slot=slot, base=origin, got=got.hex(),
                           rela=rela.hex(), wrong=bad[2].hex())
    return result


def compare(c, links):
    for key, rec in links.items():
        slot = rec["slot"]
        c.compare(".got", slot, bytes.fromhex(rec["got"]))
        c.compare(".rela.dyn", c.relative[slot][0], bytes.fromhex(rec["rela"]))


def build(tmp, found):
    _, info = prior["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = [f for f in tmp.glob("glue.glue*.rcgu.o") if " T " in run("nm", f)
             and " T alloc::raw_vec::RawVecInner<A>::finish_grow" in run("nm", "-C", f)]
    rel = run("objdump", "-dr", obj).replace(str(obj), obj.name)
    bodies = {}
    for section in rel.split("Disassembly of section .text.")[1:]:
        name = section.split(":")[0]
        if "finish_grow" in name or "do_reserve_and_handle" in name:
            raw = tmp/"body"
            run("objcopy", "-O", "binary", "-j", ".text."+name, obj, raw)
            fields = {}
            for line in section.splitlines():
                if "R_X86_64_" in line:
                    pos, kind, symbol = line.split()
                    assert symbol.endswith("-0x4")
                    if kind == "R_X86_64_PLT32":
                        assert "finish_grow" in symbol
                        key = "grow"
                    else:
                        assert kind == "R_X86_64_GOTPCREL"
                        [key] = [k for k in SLOTS if symbol[:-4].endswith(k)]
                    fields[int(pos[:-1], 16)] = key
            bodies[len(raw.read_bytes())] = (raw.read_bytes().hex(), fields)
    return dict(allocator=info["allocator"], object=sha(obj.read_bytes()), dump=rel,
                links=reconstruct(obj, SLOTS, found), bodies=bodies)


def main():
    c = shared["Comparison"]()
    found = placements(c, SLOTS)
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a), found)
        assert info == build(Path(b), found)
    compare(c, info["links"])
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    groups = peer["candidates"](c, rows)
    for reserve in sorted({g[2] for g in groups.values()}):
        tables = [hex(t) for t, g in groups.items() if g[2] == reserve]
        n = int(rows[reserve][2])
        p = reserve+{142: 96, 127: 73}[n]
        grow = p+4+struct.unpack("<i", c.read(".text", p, 4))[0]
        assert int(rows[grow][2]) == {142: 233, 127: 206}[n]
        for va in (reserve, grow):
            size = int(rows[va][2])
            target = c.read(".text", va, size)
            if n == 142:
                raw, fields = info["bodies"][size]
                placed = bytearray.fromhex(raw)
                for pos, key in fields.items():
                    dest = grow if key == "grow" else SLOTS[key]
                    struct.pack_into("<i", placed, pos, dest-va-pos-4)
                assert placed == target
            else:
                # Cross-check the alternate layout separately, without assuming generic code.
                fields = ({107: "handle_error", 123: "handle_error"} if size == 127 else
                          {96: "_rjem_rallocx", 110: "_rjem_realloc", 141: "_rjem_mallocx", 152: "_rjem_malloc"})
                for pos, key in fields.items():
                    assert target[pos-2:pos] == b"\xff\x15"
                    assert va+pos+4+struct.unpack_from("<i", target, pos)[0] == SLOTS[key]
            c.traces.append(dict(fde=rows[va], tables=tables, target=target.hex(), fields=fields,
                                 rebuilt=n == 142))
    assert len(groups) == 44 and len(c.traces) == 24 and sum(t["rebuilt"] for t in c.traces) == 22
    c.finish(HERE, dict(**info, destinations=found), bytes.fromhex("".join(r["wrong"] for r in info["links"].values())))


if __name__ == "__main__":
    main()
