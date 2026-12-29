"""Link a local writer and a second CGU importing the first writer's write_fmt."""
from pathlib import Path
import json
import re
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent/"chrono-writer-relocations/replay.py"))
shared, run = prior["shared"], prior["run"]
names = prior["METHODS"]


def candidates(c, rows):
    def ref(pc):
        return pc+4+struct.unpack("<i", c.read(".text", pc, 4))[0]

    a, _, n = c.h[".data.rel.ro"]
    groups = {}
    for t in range(a, a+n-47, 8):
        slots = [t+i for i in (0, 24, 32, 40)]
        if not all(s in c.relative for s in slots):
            continue
        g = [c.relative[s][1] for s in slots]
        if [rows.get(x, [0, 0, ""])[2] for x in g] != ["21", "108", "270", "19"]:
            continue
        assert all(rows[x][3] == ".text" for x in g)
        reserve = ref(g[1]+95)
        assert ref(g[2]+113) == reserve and rows[reserve][3] == ".text"
        groups[t] = (g, ref(g[3]+9), reserve)
    for g, owner, reserve in groups.values():
        root, back, grow = groups[owner]
        assert back == owner and root[3] == g[3] and grow == reserve
    return groups


def pair(obj, peer, t, groups):
    g, owner, reserve = groups[t]
    root = groups[owner][0]
    [sym] = re.findall(r" U (\S+reserve21do_reserve_and_handle\S+)", run("nm", obj))
    layout = []
    for index, (unit, methods, table) in enumerate([(obj, root, owner), (peer, g[:3], t)]):
        for addr, name in zip(methods, names):
            layout.append((addr, f".m{index}_{name} {addr:#x} : {{ {unit}(.text.*{name}*) }}"))
        layout.append((table, f".t{index} {table:#x} : {{ KEEP({unit}(.data.rel.ro.*)) }}"))
    script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
    script += "\n".join(line for _, line in sorted(layout))
    script += "\n/DISCARD/ : { *(.text* .eh_frame .rodata* .gcc_except_table*) } }"
    tmp = obj.parent
    (tmp/"script").write_text(script, encoding="utf-8")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    out = tmp/"peer.so"
    run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "-T", tmp/"script",
        f"--defsym={sym}={reserve:#x}", obj, peer, "-o", out)
    image = out.read_bytes()
    h = shared["sections"](image)

    def get(name, expected=None):
        va, off, size = h[name]
        assert expected is None or va == expected
        return image[off:off+size]

    rel = get(".rela.dyn")
    assert len(rel) == 11*24
    links = {addr: rel[i*96:i*96+96] for i, addr in enumerate(sorted((owner, t)))}
    got = {}
    for line in run("readelf", "-Wr", out).splitlines():
        if "R_X86_64_GLOB_DAT" in line:
            [key] = [k for k in prior["GOT"] if line.split()[4].endswith(k)]
            got[key] = int(line.split()[0], 16)
    bodies = {}
    for i, methods in enumerate((root, g[:3])):
        for name, va in zip(names, methods):
            data = bytearray(get(f".m{i}_{name}", va))
            if name != "write_char":
                pos, key = {"drop_in": (16, "_rjem_sdallocx"), "write_str": (46, "memcpy"),
                            "write_fmt": (15, "fmt5write")}[name]
                assert va+pos+4+struct.unpack_from("<i", data, pos)[0] == got[key]
                struct.pack_into("<i", data, pos, prior["GOT"][key]-va-pos-4)
            bodies[va] = bytes(data)
    return links, bodies, get(".t0", owner), get(".t1", t)


def build(tmp):
    obj, info = prior["compile_object"](tmp, Path(sys.argv[1]))
    [peer] = [f for f in tmp.glob("glue.glue*.rcgu.o")
              if " U core::fmt::Write::write_fmt" in run("nm", "-C", f)
              and "String as core::fmt::Write>::write_char" in run("nm", "-C", f)]
    info.update(peer=shared["sha"](peer.read_bytes()), peer_relocations=run("readelf", "-Wr", peer))
    return obj, peer, info


def main():
    c = shared["Comparison"]()
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    groups = candidates(c, rows)
    roots = {owner for _, owner, _ in groups.values()}
    old = {int(r["table"], 16) for r in json.loads(
        (HERE.parent/"chrono-writer-relocations/records.json").read_text(encoding="utf-8"))["traces"]}
    assert len(groups) == 44 and len(roots) == 12 and old <= roots
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        obj, peer, info = build(Path(a))
        other, second, check = build(Path(b))
        assert info == check
        originals = {}
        placed = {}
        for t in sorted(roots):
            g, owner, reserve = groups[t]
            bodies, table, rel = prior["link"](obj, t, g+[reserve])
            assert (bodies, table, rel) == prior["link"](other, t, g+[reserve])
            originals[t] = rel
            assert table == c.read(".data.rel.ro", t, 48)
            for va, name in zip(g, names, strict=True):
                assert c.read(".text", va, int(rows[va][2])).hex() == bodies[name]["placed"]
                placed[hex(va)] = bodies[name]["placed"]
            assert rel == c.read(".rela.dyn", c.relative[t][0], 96)
        for t, (g, owner, reserve) in groups.items():
            if t != owner:
                result = pair(obj, peer, t, groups)
                assert result == pair(other, second, t, groups)
                links, bodies, base, repeat = result
                assert base == repeat == c.read(".data.rel.ro", t, 48)
                assert links[owner] == originals[owner]
                for va, data in bodies.items():
                    assert data == c.read(".text", va, int(rows[va][2]))
                    placed[hex(va)] = data.hex()
                rel = links[t]
                # A local vtable link can match all RELA bytes while breaking write_fmt.
                local, _, wrong = prior["link"](obj, t, g+[reserve])
                assert wrong == rel and local["write_fmt"]["placed"] != bodies[g[3]].hex()
            else:
                rel = originals[t]
            if t not in old:
                c.compare(".rela.dyn", c.relative[t][0], rel)
            c.traces.append(dict(table=hex(t), owner=hex(owner), reserve=rows[reserve],
                                 prior=t in old, methods=[rows[x] for x in g],
                                 fmt=c.read(".text", g[3], 19).hex()))
        assert len(c.windows) == 38
        info.update(placed=placed, tables=len(groups), owners=len(roots), rejected_local_links=32)
        # The negative control is a code difference despite identical RELA.
        print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, traces=c.traces,
                              windows=c.windows, unique_bytes=len(c.data),
                              rejected_flips=2*len(c.windows)), indent=2))
        (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
