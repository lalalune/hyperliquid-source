"""Compare ThinLTO panic payload dispatch, including the two distinct vtables."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
opt = runpy.run_path(str(HERE.parent/"core-option-unwind/replay.py"))
prior, shared, run = opt["prior"], opt["shared"], opt["run"]
HANDLER, HOOK = 0x5c812d0, 0x5c9b316
TABLES = {125: 0x64c3188, 126: 0x64c31c0}
DATA = {102: 0x64c30f8, **TABLES, 591: 0x64c3e20, 813: 0x64c4120}
DEST = {125: [0x5ca75c0, 0x5ca6200, 0x5ca61e0, 0x5ca61f0],
        126: [0x5c743a0, 0x5ca5f50, 0x5caa170, 0x5caa0d0, 0x5cad600]}
# Each row gives a slot and every (FDE, disp32 offset) using that slot.
SLOTS = {
    0x64ec640: [(HANDLER, 0x44), (HANDLER, 0x76)],
    0x64df4a0: [(HANDLER, 0x8e), (0x5c743a0, 0x10), (0x5caa0d0, 0x86), (0x5caa170, 0xf3)],
    0x64df6f0: [(0x5ca5f50, 0x1e), (0x5caa0d0, 0x46), (0x5caa170, 0x50)],
    0x64df480: [(0x5ca6200, 0x15), (0x5caa170, 0x95)],
    0x64df490: [(0x5ca6200, 0x3d), (0x5caa170, 0xc9)]}
LIB = Path("/lib/x86_64-linux-gnu/libgcc_s.so.1")


def build(tmp):
    _, meta = prior["w"]["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.std-*.rcgu.o")
    objects = sorted(tmp.glob("glue*.rcgu.o"))
    dump = run("readelf", "-Wr", obj).split("\n\n")
    functions = {HANDLER: "9panicking13panic_handler0B5_", HOOK: "9panicking15panic_with_hook"}
    records = {}
    for k, addresses in DEST.items():
        [block] = [b for b in dump if f".{k}'" in b.split("\n")[0] and ".rela.data.rel.ro." in b]
        records[k] = block
        for line, addr in zip(block.splitlines()[2:], addresses, strict=True):
            fields = line.split()
            assert fields[2] == "R_X86_64_64" and fields[-1] == "0"
            functions[addr] = fields[4].removeprefix(".text.")
    info = dict(std=shared["sha"](obj.read_bytes()), allocator=meta["allocator"],
                libgcc=shared["sha"](LIB.read_bytes()), tables=records, links=[], slots=[],
                relocs=[b for b in dump if any(s+"'" in b.split("\n")[0]
                        for a, s in functions.items() if a != HOOK)])
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(base, swap=False):
        script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
        code = functions.copy()
        if swap:
            x, y = DEST[125][-2:]
            code[x], code[y] = code[y], code[x]
        for a, name in sorted(code.items()):
            script += f".f{a:x} {a:#x} : {{ *{obj.name}(.text.*{name}) }}\n"
        script += ".text : { *(.text*) }\n.plt 0x63f0a40 : { *(.plt) }\n"
        for k, a in sorted(DATA.items(), key=lambda e: e[1]):
            script += f".t{k} {a:#x} : {{ *{obj.name}(.data.rel.ro..Lanon.*.{k}) }}\n"
        script += f".got {base:#x} : {{ *(.got) }} }}"
        (tmp/"layout").write_text(script, encoding="utf-8")
        out = tmp/"probe"
        run(lld, "-flavor", "gnu", "-pie", "--unresolved-symbols=ignore-all", "--no-relax",
            "-e", "0", "-z", "norelro", "-T", tmp/"layout", *objects, LIB, "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        assert h[".got"][0] == base and h[".plt"][0] == 0x63f0a40
        assert all(h[f".f{a:x}"][0] == a for a in code)
        assert all(h[f".t{k}"][0] == a for k, a in DATA.items())
        return {name: raw[o:o+n] for name, (_, o, n) in h.items()}

    base = 0x6500000
    trial = link(base)
    [hook] = [b for b in dump if b.startswith("Relocation section '.rela.text.") and
              functions[HOOK]+"'" in b.split("\n")[0]]
    offsets = []
    for line in hook.splitlines()[2:]:
        off, _, kind, *_ = line.split()
        assert kind in ("R_X86_64_"+k for k in ("PC32", "GOTPCREL", "PLT32", "TPOFF32"))
        offsets.append(int(off, 16))
    info["hook_trial"] = trial[".f5c9b316"].hex()
    info["hook_relocations"] = hook
    info["hook_disp32"] = offsets
    alt = link(base, True)
    bodies = {a: bytearray(trial[f".f{a:x}"]) for a in functions if a != HOOK}
    info["trial"] = {hex(a): b.hex() for a, b in bodies.items()}

    def record(image, va):
        [r] = [r for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
               if struct.unpack_from("<Q", r)[0] == va]
        return r

    for k, start in TABLES.items():
        data = trial[f".t{k}"]
        assert len(data) == 56 and data == alt[f".t{k}"]
        info[f"data{k}"] = data.hex()
        for line, dest in zip(records[k].splitlines()[2:], DEST[k], strict=True):
            va = start+int(line.split()[0], 16)
            rec = record(trial, va)
            assert struct.unpack("<QQq", rec) == (va, 8, dest)
            other = record(alt, va)
            assert (rec != other) == (dest in DEST[125][-2:])
            info["links"].append(dict(va=va, dest=dest, record=rec.hex(), swapped=other.hex()))

    def resolve(image, a, j):
        return a+j+4+struct.unpack_from("<i", image[f".f{a:x}"], j)[0]

    for slot, fields in SLOTS.items():
        first = resolve(trial, *fields[0])
        assert base <= first < base+len(trial[".got"])
        origin = base+slot-first
        placed = link(origin)
        for a, j in fields:
            assert resolve(trial, a, j) == first and resolve(placed, a, j) == slot
            bodies[a][j:j+4] = placed[f".f{a:x}"][j:j+4]
        info["slots"].append(dict(slot=slot, origin=origin, fields=fields, trial=first))
        if slot == 0x64ec640:
            assert prior["slot"](placed, origin, HOOK) == slot
            info["hook"] = record(placed, slot).hex()
            info["word"] = placed[".got"][slot-origin:slot-origin+8].hex()
    info["placed"] = {hex(a): b.hex() for a, b in bodies.items()}
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for key, body in info["placed"].items():
        opt["body"](c, rows, int(key, 16), bytes.fromhex(body))
    row = rows[hex(HOOK)]
    trial = bytes.fromhex(info["hook_trial"])
    assert row[3] == ".text" and int(row[1], 16)-HOOK == len(trial) == 476
    target = c.read(".text", HOOK, len(trial))
    mask = {i for off in info["hook_disp32"] for i in range(off, off+4)}
    assert len(mask) == 4*len(info["hook_disp32"]) and max(mask) < len(trial)
    diff = [i for i, (x, y) in enumerate(zip(trial, target, strict=True)) if x != y]
    assert diff and set(diff) <= mask and 0 not in mask
    info["hook_comparison"] = dict(fde=row, target=target.hex(), differences=diff,
                                   unmasked=len(trial)-len(mask))
    for k, va in TABLES.items():
        assert c.read(".data.rel.ro", va, 56).hex() == info[f"data{k}"]
    for e in info["links"]:
        va, dest = c.relative[e["va"]]
        assert dest == e["dest"]
        c.compare(".rela.dyn", va, bytes.fromhex(e["record"]))
    c.compare(".got", 0x64ec640, bytes.fromhex(info["word"]))
    c.compare(".rela.dyn", c.relative[0x64ec640][0], bytes.fromhex(info["hook"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
