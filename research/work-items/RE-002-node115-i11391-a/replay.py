"""Static startup registration link for Linux x86-64 node 115."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
LLD = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip()) / (
    "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")
BASE = 0x63f36c0
TAGS = ("DT_FINI_ARRAY", "DT_FINI_ARRAYSZ", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(name, filename="linked-comparison.json"):
    folder = HERE.parent / ("RE-002-node115-" + name)
    report = json.loads((folder / filename).read_bytes())
    assert report["target_sha256"] == SHA
    return report


def sources():
    # Rank units without consulting .init_array, .rela.dyn or teardown sites.
    rows = []
    for part in ("source-link", "text-tail"):
        rows.extend(load("rocksdb-snappy-" + part)["records"])
    first = {}
    ctors = {}
    for r in sorted(rows, key=lambda r: r["start"]):
        if len(r["builds"]) != 1:
            continue
        b, = r["builds"]
        unit, sym = b["unit"], b["symbol"]
        first.setdefault(unit, r["start"])
        if sym.startswith("startup._GLOBAL__sub_I_"):
            assert unit not in ctors
            ctors[unit] = (r["start"], r["end"], unit, sym, r["sha256"])
    assert len(ctors) == 164
    rocks = [ctors[u] for u in sorted(ctors, key=first.get)]
    jem, = [r for r in load("jemalloc-source-link")["records"]
            if r["builds"][0]["symbol"] == "startup.jemalloc_constructor"]
    bl = load("blst-portable-link")["compared_sections"][".text.startup"]
    va = int(bl["va"], 16)
    std, = [r for r in load("std-table-link")["records"]
            if "ARGV_INIT_ARRAY12init_wrapper" in r["source_symbol"]]
    argv = int(std["id"].split("-")[-1], 16)
    crt = load("crt-object-windows", "records.json")

    def entry(symbol):
        r, = [r for r in crt["records"] if r["symbol"] == symbol]
        return (r["start"], r["end"], r["object"], symbol,
                r["source_body_sha256"])

    ordered = [entry("__do_global_dtors_aux"),
               (argv, argv+std["length"], "std", "init_wrapper", std["sha256"]),
               entry("frame_dummy"), (va, va+bl["bytes"], "blst", "__blst_cpuid", bl["sha256"]),
               *rocks, (jem["start"], jem["end"], jem["builds"][0]["unit"],
                        "jemalloc_constructor", jem["sha256"])]
    return ordered, first


def link(tmp, rows, ordinary):
    names = ["teardown", "argv"] + [f"member_{i}" for i in range(len(rows)-2)]
    declarations = "".join(f"fn {n}();\n" for n in names[2:])
    include = tmp / "members.rs"
    include.write_text('extern "C" {\n' + declarations + '}\n#[used]\n'
                       '#[link_section = ".init_array"]\n'
                       f'static NATIVE: [Entry; {len(names)-2}] = [' + ",".join(names[2:]) + "];\n", encoding="utf-8")
    script = tmp / "place.ld"
    script.write_text("""
SECTIONS {
  .anchor 0x10000 : { *(.anchor) }
  .fini_array 0x63f36c0 : { *(.fini_array) }
  .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array)) }
}
""" + "".join(f"HIDDEN({n} = ADDR(.anchor) + {r[0]-0x10000});\n"
              for n, r in zip(names, rows)), encoding="utf-8")
    obj, argv = tmp / "reg.o", tmp / "argv.o"
    out = tmp / "link"
    for dest, flags in [(obj, []), (argv, ["--cfg", "argv_only"] +
                                    (["--cfg", "ordinary"] if ordinary else []))]:
        subprocess.run(RUST + ["--crate-type=lib", "--emit=obj", "-Cpanic=abort",
                               HERE / "registrations.rs", "-o", dest] + flags,
                       env=dict(os.environ, NATIVE_LIST=str(include)), check=True)
    subprocess.run([LLD, "-flavor", "gnu", "-pie", "-e", "argv", "-T", script,
                    obj, argv, "-o", out], check=True)
    return extract(out)


def extract(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        dyn = elf.get_section_by_name(".dynamic")
        tags = {t.entry.d_tag: t.entry.d_val for t in dyn.iter_tags() if t.entry.d_tag in TAGS}
        arrays = b"".join(elf.get_section_by_name(s).data() for s in (".fini_array", ".init_array"))
        rel = elf.get_section_by_name(".rela.dyn").data()
        records = [rel[i:i+24] for i in range(0, len(rel), 24)
                   if BASE <= int.from_bytes(rel[i:i+8], "little") < BASE+1352]
        return tags, arrays, records


def diff(a, b):
    assert len(a) == len(b) == 169
    return [i for i in range(169) if a[i] != b[i]]


def main():
    assert __debug__ and sha(NODE.read_bytes()) == SHA
    print("RE-002 #11391 node #115", SHA)
    rows, first = sources()
    fdes = {int(a, 16): int(b, 16) for a, b, *_ in
            (line.split() for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
    with NODE.open("rb") as f:
        text = ELFFile(f).get_section_by_name(".text")
        raw, base = text.data(), text["sh_addr"]
    for a, b, unit, sym, digest in rows:
        assert sha(raw[a-base:b-base]) == digest, sym
        if unit != "crtbeginS.o":
            assert fdes[a] == b
    print("entry bytes", sum(b-a for a,b,*_ in rows), "167 FDEs + 2 CRT symbols")
    print(subprocess.check_output([LLD, "-flavor", "gnu", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as temp:
        tmp = Path(temp).resolve()
        tags, words, built = link(tmp, rows, False)
        _, _, other = link(tmp, rows, True)
    linked = b"".join(built)
    if sys.argv[1:] == ["--emit"]:
        (HERE / "linked.bin").write_bytes(linked)
    assert linked == (HERE / "linked.bin").read_bytes()
    with NODE.open("rb") as f:
        section = ELFFile(f).get_section_by_name(".rela.dyn")
        assert section["sh_addr"] == section["sh_offset"] == 0x6be8
        assert section.data()[:4056] == linked
    actual, data, records = extract(NODE)
    print(tags, "array bytes", len(words), sha(words))
    print("RELA", len(built), "linked", sha(b"".join(built)), "target", sha(b"".join(records)))
    assert len(tags) == 4 and tags == actual and words == data and len(words) == 1352
    assert not diff(built, records)
    print("ordinary argv differing records", len(diff(other, records)))
    assert diff(other, records) == list(range(1,169))
    bad = records.copy()
    bad[4], bad[5] = bad[4][:16]+bad[5][16:], bad[5][:16]+bad[4][16:]
    assert diff(built, bad) == [4,5]
    print("swapped cache/convenience addends rejected at slots 3,4")
    print("slot\tfirst_unit_va\tentry\tend\tunit\tsymbol\traw_rela_hex")
    for i, ((a,b,u,s,_), record) in enumerate(zip(rows, built)):
        assert record[:8] == (BASE+8*i).to_bytes(8,"little")
        assert record[8:] == (8).to_bytes(8,"little") + a.to_bytes(8,"little")
        print(i-1 if i else "fini", hex(first[u]) if u in first else "-",
              hex(a), hex(b), u, s, record.hex(), sep="\t")


if __name__ == "__main__":
    main()
