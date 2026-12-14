"""Extract the full 571-byte specialization and compiler-selected anonymous inputs."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


def digest(raw):
    return sha256(raw).hexdigest()


def table_for(sections, i):
    table, = [s for s in sections if s["sh_type"] == "SHT_RELA" and s["sh_info"] == i]
    return table


def symbols(directory, prefix, required, error_name):
    result = {}
    for obj in sorted(directory.glob(prefix+".tokio-*.rcgu.o")):
        blob = obj.read_bytes()
        if not any(name.encode() in blob for name in required):
            continue
        elf = ELFFile(io.BytesIO(blob))
        secs = list(elf.iter_sections())
        syms = elf.get_section_by_name(".symtab")
        for symbol in syms.iter_symbols():
            if symbol.name not in required or not isinstance(symbol["st_shndx"], int):
                continue
            i = symbol["st_shndx"]
            p = required[symbol.name]
            start = symbol["st_value"]
            raw = secs[i].data()[start:start+symbol["st_size"]]
            if p in (267, 365):
                assert len(raw) == {267: 25, 365: 104}[p]
                result[p] = dict(length=len(raw), literal_sha256=digest(raw))
                continue
            relocations = {r["r_offset"]-start: r for r in table_for(secs, i).iter_relocations()
                           if start <= r["r_offset"] < start+len(raw)}
            ptrs = {pos: syms.get_symbol(r["r_info_sym"]) for pos, r in relocations.items()}
            if p == 274:
                assert len(raw) == 32 and set(ptrs) == {0, 24}
                assert ptrs[0].name == error_name
                assert "io5error" in ptrs[24].name and "Debug3fmt" in ptrs[24].name
                result[p] = dict(drop_field=516, formatter="std::io::Error::Debug",
                                 size=int.from_bytes(raw[8:16], "little"), alignment=int.from_bytes(raw[16:24], "little"))
            else:
                assert len(raw) == 24 and set(ptrs) == {0}
                offset = ptrs[0]["st_value"]+relocations[0]["r_addend"]
                path = secs[ptrs[0]["st_shndx"]].data()[offset:offset+int.from_bytes(raw[8:16], "little")]
                assert len(path) == int.from_bytes(raw[8:16], "little")
                suffix = path[path.rindex(b"/src/runtime/io/"):].decode()
                result[p] = dict(suffix=suffix, line=int.from_bytes(raw[16:20], "little"),
                                 column=int.from_bytes(raw[20:24], "little"))
    assert set(result) == {267, 274, 281, 365, 372}
    return result


def collect(directory):
    methods = set()
    prefix = ".text._ZN87_$LT$tokio..io..poll_evented..PollEvented"
    for obj in sorted(directory.glob("greetings-*.greetings.*.rcgu.o")):
        blob = obj.read_bytes()
        if prefix.encode() not in blob:
            continue
        elf = ELFFile(io.BytesIO(blob))
        secs = list(elf.iter_sections())
        for i, section in enumerate(secs):
            if not section.name.startswith(prefix) or section["sh_size"] != 571:
                continue
            table = table_for(secs, i)
            syms = secs[table["sh_link"]]
            fn, = [x for x in syms.iter_symbols() if x["st_info"]["type"] == "STT_FUNC" and x["st_shndx"] == i]
            raw = section.data()
            assert fn["st_size"] == len(raw) and fn["st_value"] == 0 and "Drop$GT$4drop" in fn.name
            refs, names, anonymous = [], {}, {}
            for r in table.iter_relocations():
                p, k, a = r["r_offset"], r["r_info_type"], r["r_addend"]
                name = syms.get_symbol(r["r_info_sym"]).name
                assert k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4)
                if k == 2:
                    assert name.startswith("anon.")
                    anonymous[name] = p
                names[p] = name
                refs.append([p, k, a])
            assert names[336] == names[534] != names[516]
            assert all("io..error..Error" in names[p] for p in (336, 516))
            normalized = {p: ("anonymous" if x in anonymous else x.split("17h")[0].split(".llvm.")[0])
                          for p, x in names.items()}
            assets = symbols(directory, obj.name.split(".")[0], anonymous, names[516])
            spec = dict(symbol=fn.name.split("17h")[0], refs=refs, names=normalized, assets=assets, sha256=digest(raw))
            methods.add((raw, (json.dumps(spec, sort_keys=True, separators=(",", ":"))+"\n").encode()))
            print(obj.name, "section", i, "object", digest(blob), "code", digest(raw))
    if len(methods) != 1:
        raise ValueError("expected one distinct 571-byte PollEvented specialization")
    return next(iter(methods))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    code, report = collect(args.target_dir)
    for name, blob in (("unlinked-code.bin", code), ("compiler.json", report)):
        if args.output_dir:
            (args.output_dir/name).write_bytes(blob)
        else:
            assert (Path(__file__).resolve().parent/name).read_bytes() == blob
        print(digest(blob), name)
