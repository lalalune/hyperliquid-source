"""Check the same-build typed edge from each Rayon bridge to both RawVec growth stages."""
from pathlib import Path
import json
import struct
import sys

from capture import check_capture, extract, function
from place import HERE, WORK, LANES, SHA, Outside, compare, only, require, sha, trimmed


def linked(functions, symbol):
    obj, section, start, size = functions[symbol]
    data = obj.section(section)
    require(start == 0 and len(data) == size and symbol in obj.section_name(section), "complete growth helper")
    relas = [(off, k, add, obj.symbol(idx)) for off, (k, idx, add) in sorted(obj.relocations(section).items())]
    require(all(data[off:off+4] == bytes(4) for off, _, _, _ in relas), "growth field")
    return data, relas, obj.frame(section, 0)


def verify(t, addr, built, old):
    data, relas, frame = built
    require(addr == old["start"] and sha(data) == old["source_body_sha256"]
            and sha(t.body(addr)) == old["target_sha256"], "growth comparison hashes")
    require(frame["range"] == len(data) and not frame["lsda"] and not frame["personality"], "growth FDE")
    header = t.fdes[addr]
    cie, fde = header["cie"], header["fde"]
    require(t.read(cie, len(frame["cie"])) == frame["cie"], "growth CIE")
    n, = struct.unpack("<I", t.read(fde, 4))
    require(trimmed(frame["cfa"]) == trimmed(t.read(fde+16, n-12)), "growth CFI")
    fields = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in relas]
    comparison = compare(data, t.body(addr), fields)
    require(comparison["relocation_qualified"] and comparison["raw_equal_bytes"] == old["raw_equal"],
            "growth helper")
    for (off, kind, add, name), r in zip(relas, old["relocations"], strict=True):
        instr, dest = t.edges(addr)[off]
        child = t.relative[dest] if kind == 9 else dest
        require((off, kind, add, dest, child) == (r["offset"], r["type"], r["addend"],
                int(r["destination"], 16), int(r["child"], 16)), "growth reference")
        require((kind == 4 and "11finish_grow" in name) or name == r["symbol"].removeprefix("_rjem_"),
                "growth symbol")
    return sha(data)


def main(root):
    t = Outside()
    compiler = json.loads((HERE / "compiler.json").read_bytes())
    grow = compiler["helpers"]["grow"]
    addr = only(t.matches("grow", bytes.fromhex(grow["raw"]), grow["fields"]))
    slot = t.got(addr)
    finish = t.edges(addr)[0x35][1]
    prior = json.loads((WORK / "RE-009-i3910-checkpoint-grow/census.json").read_bytes())
    require(prior["target_sha256"] == SHA, "prior target")
    print("node115", SHA)
    print("GOT, grow_one, finish_grow", hex(slot), hex(addr), hex(finish))
    for mode, sizes in (("internal", (87, 198)), ("exported", (99, 349)), ("realloc", (99, 233))):
        for lane in LANES if mode == "realloc" else ("slot",):
            objs, funcs = extract(root / mode, lane)
            bridge = function(objs, funcs, "bridge", True)
            check_capture(json.loads(json.dumps(bridge, sort_keys=True)), compiler["rows"][lane]["bridge"])
            _, helpers = extract(root / mode, lane, "libbatch.librecord.record.")
            ref = only(r for r in bridge["fields"] if r["role"] == "grow")
            require(ref["kind"] == 9 and ref["addend"] == -4, "growth GOT reference")
            first = linked(helpers, ref["symbol"])
            second = linked(helpers, only(name for _, _, _, name in first[1] if "11finish_grow" in name))
            lengths = len(first[0]), len(second[0])
            require(lengths == sizes, "growth control")
            print(mode, lane, "bridge", bridge["sha256"], "GOT field", hex(ref["offset"]),
                  "sizes", lengths, "hashes", sha(first[0]), sha(second[0]))
            if mode == "realloc":
                verify(t, addr, first, only(prior["records"]))
                verify(t, finish, second, prior["shared"])
                other = sorted(f[-1] for name, f in helpers.items() if "8grow_one" in name
                               and name != ref["symbol"])
                require(other == [100, 100], "other strides")
    print("3 typed bridge to grow_one to finish_grow chains, 2 negative slot builds")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
