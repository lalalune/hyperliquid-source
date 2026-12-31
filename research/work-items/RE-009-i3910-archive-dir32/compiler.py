"""ET_REL capture. This module never opens the node or destination records."""
from hashlib import sha256
import json
from pathlib import Path
import sys

WI = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(WI / "RE-009-i3910-storage-reference-check"),
                str(WI / "RE-009-i3910-unwind-review")]
import refs
import capture
import frames

def digest(b):
    return sha256(b).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def only(entries, why):
    values = list(entries)
    require(len(values) == 1, (why, len(values)))
    return values[0]


class Symbols:
    """The same cross-object lookup as the reference verifier, without a target."""
    symbol = refs.placer.Placer.symbol

    def __init__(self, blobs):
        self.build = refs.placer.Build(blobs)


def own_fields(obj, sec, off, size):
    return [(i - off, *r) for i, r in sorted(obj.relocations(sec).items()) if off <= i < off + size]


def emission(eng, obj, sec, off, size, names):
    body, mask = obj.body(sec, off, size)
    rr = own_fields(obj, sec, off, size)
    fields = [[at, kind, add] for at, kind, _, add in rr]
    require([(x[0], 4) for x in fields] == list(mask), "nonstandard field")
    frame = obj.frame(sec, off)
    row = capture.compiler_record(obj, names, sec, off, body, fields, frame)
    refs_out = []
    literal_order = []
    for at, kind, i, add in rr:
        delta, ref = refs.compiled(eng, obj, i, add, (obj, sec, off, None))
        name, source, area, value, length, tag = eng.symbol(obj, i)
        entry = dict(offset=at, kind=kind, addend=add, delta=delta, compiled=ref)
        if "data" in ref and len(ref["data"]) == 4:
            require(source is obj and value==0 and source.section(area).hex()==ref["data"]
                    and not source.relocations(area), "two-byte literal boundary")
            literal_order.append([at, area])
        if "data" in ref and len(ref["data"]) == 64:
            data = source.section(area)
            require(source.section_name(area)==".rodata.str1.1" and
                    (value == 0 or data[value-1] == 0) and data.index(0,value) == value+31,
                    "single compiler format element")
        if "cell" in ref:
            data = source.section(area)[value:value+length]
            rels = own_fields(source, area, value, length)
            require(len(data) == 32 and len(rels) == 1, "LazyLock layout")
            pos, kind, index, plus = rels[0]
            require((pos, kind, plus) == (0, 1, 0), "LazyLock callback field")
            init, owner, part, start, n, _ = eng.symbol(source, index)
            if not n:
                funcs = [(labels, size) for labels, s, a, size in owner.functions() if (s,a)==(part,start)]
                labels, n = only(funcs, "LazyLock callback")
                init = labels[0]
            entry["static"] = dict(initial=data.hex(), callback=refs.plain(init), size=n)
        if "function" in ref:
            addr = value+add+4 if tag == refs.placer.SECTION else value
            raw = source.section(area)[addr:addr+ref["size"]]
            require(digest(raw) == ref["sha256"], "nonzero child placeholder")
            entry["child"] = raw.hex()
        refs_out.append(entry)
    require(len(literal_order)==2 and literal_order[0][1]+1==literal_order[1][1], "literal order")
    row["literal_order"] = literal_order
    row["references"] = refs_out
    return row


def extract(directory):
    blobs = list(capture.objects(directory))
    eng = Symbols(blobs)
    hits = ((obj, s, a, n, names) for obj in eng.build.objects
            for names, s, a, n in obj.functions() if any(k.endswith("4base2fu12file_n_lines") for k in names))
    return emission(eng, *only(hits, "line counter"))


if __name__ == "__main__":
    print(json.dumps(extract(Path(sys.argv[1])), indent=2, sort_keys=True))

