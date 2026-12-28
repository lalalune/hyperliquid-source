"""Compare the central call with the real IndexMap method, plus both lookup edges."""
import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import verify as v
from verify import HERE, PC, SHA, check, unwind, ELFFile

LABEL, HASH, FIND, WRITE = 0x2c55890, 0x2b6e540, 0x26fe810, 0x2b41610
SITES = {
    LABEL: {84: 0x64e7d18, 100: 0x60e67d, 151: HASH, 215: FIND, 232: 0x60e663,
            264: 0x64df4a0, 354: PC, 383: 0x64df4a0, 391: 0x63f0a50},
    HASH: {117: WRITE},
    FIND: {226: 0x64379f0, 232: 0x64df520, 261: 0x6437a08, 267: 0x64df520,
           274: 0x6437880, 283: 0x64df620, 290: 0x64379d8, 296: 0x64df520},
    WRITE: {},
}
GOT = {0x64e7d18: ("label_taken", 0x446a8e0), 0x64df4a0: ("sdallocx", 0x635de30),
       0x64df520: ("add_overflow", 0x1681da0), 0x64df620: ("bounds_check", 0x1680cbf)}


def build(tmp, alloc):
    ix = v.dependency(v.MAP, tmp/"map", "indexmap", v.REMAP)
    root = v.ALLOC.parent
    support = (root/"support/src/lib.rs").read_text(encoding="utf-8")+"\n"+(HERE/"support.rs").read_text(encoding="utf-8")
    (tmp/"support.rs").write_text(support, encoding="utf-8")
    env = dict(os.environ, RUSTC_BOOTSTRAP="1")
    subprocess.run([*v.FLAGS, *ix, "-Zshare-generics=yes", "--crate-type=rlib",
                    "-Ccodegen-units=8", "support.rs"], cwd=tmp, env=env, check=True)
    src = (root/"src/main.rs").read_text(encoding="utf-8")
    src = src[:src.index("/// 20-byte")]+"use support::H160;\n"+src[src.index("/// Error enum"):]
    src = src.replace("support::label_taken(&label, &self.chs, &self.eng)",
                      "{let e=&self.eng; support::label_taken(&label, &self.chs, e)}")
    extra = (HERE/"example.rs").read_text(encoding="utf-8")
    src = (src[:src.index("fn main()")] + extra[extra.index("fn reserve"):] + "\n"
           + extra[extra.index("pub fn keep"):extra.index("#[global_allocator]")])
    dual = (v.PACKETS/"RE-010-i3924-class-lookup-chain/dual.rs").read_text(encoding="utf-8")
    key = dual[dual.index("#[derive(Clone, Copy, PartialEq, Eq)]\nstruct Key"):dual.index("fn main()")]
    src += key.replace("touch", "key_ops").replace("black_box(", "std::hint::black_box(")
    src = src.replace("    keep();", """    keep();
    std::hint::black_box(St::set_label as fn(_, _, _) -> _);
    uses::keep();
    std::hint::black_box(key_ops::<16> as *const ());
    std::hint::black_box(std::hash::DefaultHasher::write as *const ());""")
    check(src.count("v.insert(label);") == 3, "direct insertion")
    (tmp/"example.rs").write_text(src, encoding="utf-8")
    subprocess.run([*v.FLAGS, *ix, *alloc, "--extern", "support=libsupport.rlib",
                    "-Zshare-generics=no", "-Ccodegen-units=3", "-Cllvm-args=-inline-threshold=50",
                    "--emit=obj", "-Csave-temps", "--cfg", "neg_late_eng", "example.rs"],
                   cwd=tmp, env=env, check=True)
    return sorted(tmp.glob("example.example.*.rcgu.o"))


def compare(tmp, node, alloc):
    paths = build(tmp, alloc)
    definitions = {}
    for path in paths:
        obj = unwind.Object(path.read_bytes())
        for names, s, off, size in obj.functions():
            for name in names:
                definitions[name] = obj, s, off, size
    caller, = [name for name in definitions if "2St9set_label" in name]
    selected = {LABEL: caller}
    rows, locations = [], {}
    for pc, destinations in SITES.items():
        name = selected[pc]
        obj, s, off, size = definitions[name]
        target = node.frame(pc)
        check(not off and len(obj.section(s)) == size == target["range"], "extent")
        check(unwind.cause(obj.frame(s, 0), target) == "equal", "unwind")
        raw = obj.section(s)
        native = node.body(pc, size)
        rels = obj.relocations(s)
        check(rels.keys() == destinations.keys(), "all relocations")
        placed, refs = bytearray(raw), []
        for at, (kind, sym, add) in sorted(rels.items()):
            dest = destinations[at]
            label = obj.symbol(sym)
            check(add == -4 and not obj.syms[sym][3] and raw[at:at+4] == bytes(4), "field")
            if kind == 4:
                if dest == 0x63f0a50:
                    check(label == "_Unwind_Resume", "resume")
                else:
                    check(label in definitions, "definition")
                    selected[dest] = label
            elif kind == 9:
                suffix, va = GOT[dest]
                check(label.endswith(suffix) and node.slots[dest] == hex(va), "slot")
            else:
                check(kind == 2, "PC32")
                data = obj.syms[sym][2]
                blob = obj.section(data)
                start = node._offset(".rodata" if pc == LABEL else ".data.rel.ro", dest)
                check(blob and blob == node.data[start:start+len(blob)], "data")
                if pc == FIND:
                    (pos, (typ, i, extra)), = obj.relocations(data).items()
                    check((pos, typ) == (0, 1) and len(blob) == 24, "Location")
                    _, _, section, value, _ = obj.syms[i]
                    n = struct.unpack_from("<Q", blob, 8)[0]
                    path = obj.section(section)[value+extra:value+extra+n]
                    addr = int(node.slots[dest], 16)
                    where = node._offset(".rodata", addr)
                    check(len(path) == n and path == node.data[where:where+n], "path")
                    locations[hex(dest)] = [blob.hex(), addr, path.decode()]
            struct.pack_into("<i", placed, at, dest+add-pc-at)
            refs.append([at, kind, label, dest])
        check(placed == native, "sparse placement")
        rows.append(dict(pc=pc, name=name, object=raw.hex(), fields=refs, placed=placed.hex(),
                         fde=target["fde"], raw=sum(a == b for a, b in zip(raw, native))))
    insert, s, _, n = definitions[selected[PC]]
    other, = json.loads((HERE/"census.json").read_text(encoding="utf-8"))["records"]
    check(n == 81 and selected[PC] == other["symbol"], "separate code generation")
    check("H160" in selected[HASH] and "4find" in selected[FIND], "key type")
    wrong, = [key for key in definitions if "3KeyKj10" in key and "4hash" in key]
    obj, i, _, size = definitions[wrong]
    data, fields = obj.body(i, 0, size)
    check(size == 363 and not unwind.same_code(data, fields, node.body(HASH, size)), "wrong key")

    # Ordinary link retains the consumer's own short insertion. No substitution.
    script = "SECTIONS {\n"
    for pc in sorted(SITES):
        script += f" .f{pc:x} {pc:#x} : {{ KEEP(*(.text.{selected[pc]})) }}\n"
    script += " .text 0x5700000 : { *(.text*) }\n /DISCARD/ : { *(.eh_frame*) }\n}\n"
    (tmp/"joint.ld").write_text(script, encoding="utf-8")
    (tmp/"local.ver").write_text("{ local: *; };\n", encoding="utf-8")
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(root)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([lld, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
                    "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", "joint.ld",
                    *[p.name for p in paths], "-o", "joint"], cwd=tmp, check=True)
    elf = ELFFile(io.BytesIO((tmp/"joint").read_bytes()))
    for r in rows:
        pc = r["pc"]
        section = elf.get_section_by_name(f".f{pc:x}")
        linked = section.data()
        native = bytes.fromhex(r["placed"])
        check(section["sh_addr"] == pc and len(linked) == len(native), "LLD extent")
        for pos, _, _, dest in r["fields"]:
            if dest in SITES:
                check(linked[pos:pos+4] == native[pos:pos+4], "direct edge")
        if pc in (HASH, WRITE):
            check(linked == native, "linked hash")
        r.update(linked=linked.hex(), linked_equal=sum(x == y for x, y in zip(linked, native)))
    return dict(target=SHA, rows=rows, locations=locations, short_method=insert.section(s).hex(),
                different_key=data.hex())


def main():
    node = unwind.load_target()
    v.context(node, ELFFile(io.BytesIO(node.data)))
    alloc = v.dependency(v.ALLOC, v.ROOT/"work/i3924-label-insert-allocator", "tikv-jemallocator")
    results = []
    for _ in range(2):
        with TemporaryDirectory(dir="work") as tmp:
            results.append(compare(Path(tmp).resolve(), node, alloc))
    first, second = results
    check(first == second, "second build")
    raw = json.dumps(first, indent=2)+"\n"
    out = HERE/"caller.json"
    if sys.argv[1:] == ["--write"]:
        out.write_text(raw, encoding="utf-8")
    check(out.read_text(encoding="utf-8") == raw, "caller report")
    print("RE-010 #3924 node #115", SHA)
    for r in first["rows"]:
        print(hex(r["pc"]), "object", r["raw"], "LLD", r["linked_equal"], "placed", len(r["placed"])//2)
    print("Two builds. Four equal CFI records. Insertion symbol equal, 81 versus 993 bytes.")


if __name__ == "__main__":
    main()
