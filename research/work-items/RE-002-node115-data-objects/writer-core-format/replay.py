"""Link six String::write_fmt placements to the ThinLTO core definition."""
from pathlib import Path
import json
import re
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
writer = runpy.run_path(str(HERE.parent/"chrono-writer-relocations/replay.py"))
shared, run = writer["shared"], writer["run"]
FMT = 0x1680500
SLOT = 0x64df6f0


def build(tmp):
    obj, info = writer["compile_object"](tmp, Path(sys.argv[1]))
    [core] = tmp.glob("glue.core-*.rcgu.o")
    info["core"] = shared["sha"](core.read_bytes())
    [reserve] = re.findall(r" U (\S+reserve21do_reserve_and_handle\S+)", run("nm", obj))
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(group, table, fmt, base):
        placement = [(fmt, ".fmt", "*(.text.*core3fmt5write)"),
                     (table, ".vt", f"{obj}(.data.rel.ro.*)")]
        placement.extend((a, "."+name, f"{obj}(.text.*{name}*)")
                         for a, name in zip(group, writer["METHODS"]))
        script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
        for a, name, pattern in sorted(placement):
            script += f"{name} {a:#x} : {{ {pattern} }}\n"
        script += f".got {base:#x} : {{ *(.got) }}\n"
        script += "/DISCARD/ : { *(.text* .eh_frame .rodata* .data* .gcc_except_table*) } }"
        (tmp/"script").write_text(script, encoding="utf-8")
        out = tmp/"fmt.so"
        run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "--no-relax", "-z", "norelro",
            "-T", tmp/"script", f"--defsym={reserve}={group[4]:#x}", obj, core, "-o", out)
        image = out.read_bytes()
        h = shared["sections"](image)

        def data(key):
            a, off, n = h[key]
            return image[off:off+n]

        [record] = [r for r in struct.iter_unpack("<QQq", data(".rela.dyn")) if r[1:] == (8, fmt)]
        slot = record[0]
        j = slot-h[".got"][0]
        assert 0 <= j <= len(data(".got"))-8
        return dict(base=base, slot=slot, got=data(".got")[j:j+8].hex(),
                    rela=struct.pack("<QQq", *record).hex(), body=data(".fmt").hex(),
                    caller=data(".write_fmt").hex(), table=table, start=group[3],
                    vtable=data(".vt").hex(), dynamic=data(".rela.dyn").hex())

    inputs = json.loads((HERE.parent/"chrono-writer-relocations/records.json").read_text(encoding="utf-8"))
    assert inputs["node115"] == shared["SHA"]
    pairs = [(g, int(t["table"], 16)) for g, t in zip(writer["GROUPS"], inputs["traces"], strict=True)]
    trial = link(*pairs[0], FMT, SLOT)
    base = SLOT*2-trial["slot"]
    info["links"] = [link(*pair, FMT, base) for pair in pairs]
    info["shift"] = link(*pairs[0], FMT+16, base)
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for r in info["links"]:
        assert r["slot"] == SLOT
        for va, key in [(r["start"], "caller"), (FMT, "body")]:
            raw = bytes.fromhex(r[key])
            assert rows[va][2:4] == [str(len(raw)), ".text"]
            assert c.read(".text", va, len(raw)) == raw
        caller = bytes.fromhex(r["caller"])
        assert r["start"]+13+struct.unpack_from("<i", caller, 9)[0] == r["table"]
        assert r["start"]+19+struct.unpack_from("<i", caller, 15)[0] == SLOT
        assert c.read(".data.rel.ro", r["table"], 48).hex() == r["vtable"]
        record = struct.pack("<QQq", r["table"]+40, 8, r["start"])
        assert record in bytes.fromhex(r["dynamic"])
        assert c.read(".rela.dyn", c.relative[r["table"]+40][0], 24) == record
        c.compare(".got", SLOT, bytes.fromhex(r["got"]))
        c.compare(".rela.dyn", c.relative[SLOT][0], bytes.fromhex(r["rela"]))
        c.traces.append([rows[r["start"]], rows[FMT]])
    bad, first = info["shift"], info["links"][0]
    assert all(bad[k] == first[k] for k in ("got", "caller", "body"))
    assert bad["rela"] != first["rela"]
    c.finish(HERE, info, bytes.fromhex(bad["rela"]))


if __name__ == "__main__":
    main()
