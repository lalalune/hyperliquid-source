"""Extract full independent Rust objects, before importing any #115 image code."""
from pathlib import Path
import json
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import label, require, section, sha


def capture(base):
    result = {}
    for name in ("o2", "t16", "f16"):
        funcs = []
        for file in sorted((base/name).glob("probe.probe*.o")):
            with file.open("rb") as h:
                elf = ELFFile(h)
                require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "ELF")
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                        continue
                    n = sym.name
                    if "_ZN90_" in n and "BufWriter" in n and name == "f16":
                        code = elf.get_section(sym["st_shndx"]).data()
                        require(len(code) == sym["st_size"] == 31 and sym["st_value"] == 0, "flush control")
                        result["separate_flush"] = dict(body=code.hex(), symbol=n)
                        continue
                    if name == "f16":
                        continue
                    if ("_ZN90_" in n and "BufWriter" in n) or "io..error..Error" in n:
                        rec = section(elf, sym)
                        rec.update(object=file.name, object_sha256=sha(file.read_bytes()))
                        funcs.append(rec)
        if name == "f16":
            continue
        writer, = [s for s in funcs if "BufWriter" in s["symbol"]]
        n = len(bytes.fromhex(writer["body"]))
        require(n == {"o2": 482, "t16": 442}[name], "unexpected writer")
        calls = [s.removeprefix(".text.") for _, s, k, _ in writer["fields"] if k == 4 and "io..error" in s]
        require(len(calls) == 2 and calls[0] == calls[1], "two direct cleanup edges")
        local, = [s for s in funcs if s["symbol"] == calls[0] and s["object"] == writer["object"]]
        require(len(bytes.fromhex(local["body"])) == (207 if n == 482 else 206), "local helper size")
        result[str(n)] = writer
        for s in funcs:
            if s is writer:
                continue
            require(label(s["symbol"]) == label(calls[0]), "same Error type")
            key = str(len(bytes.fromhex(s["body"])))
            if key not in result:
                result[key] = s
            else:
                require(s["body"] == result[key]["body"] and s["fields"] == result[key]["fields"], "repeated Error")
    require(set(result) == {"442", "482", "206", "207", "209", "separate_flush"}, "object inventory")
    require(result["482"]["symbol"] == result["442"]["symbol"] and
            result["207"]["symbol"] == result["209"]["symbol"], "cross-profile symbol")
    for key, s in result.items():
        body = bytes.fromhex(s["body"])
        fields = s.get("fields", [])
        require(all(add == -4 and body[o:o+4] == bytes(4) for o, _, _, add in fields), "unplaced field")
        print(key, len(body), "bytes", sha(body), len(fields), "fields", s.get("object", ""))
    return result


if __name__ == "__main__":
    obj = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(obj, indent=2, sort_keys=True)+"\n")
