"""RE-001 #3929. Nested reader and work cancellation. MIT, static only."""
from collections import Counter
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
CHAIN = Path("research/work-items/RE-001-node115-consensus-timeout-chain")
sys.path.insert(0, str(CHAIN))
import compare_chain as c
from flow import WORK, ROWS, OPT, LINKS, FREE, OBJECT, decode


def caller(img, ends):
    routes = c.graph(img, ends)
    base = routes["base"]
    poll = 0x5a77350
    evidence = {}

    def check(pc, data):
        if not (poll <= pc < pc + len(data) <= ends[poll]):
            raise AssertionError()
        if not (c.read(img, pc, len(data)) == data):
            raise AssertionError()
        evidence[hex(pc)] = data.hex()

    def offset(index):
        return struct.pack("<I", base + index)

    for pc in (0x5a77ab3, 0x5a78b8f):
        check(pc, b"\x48\x8b\xb3" + offset(0x1d8) + bytes.fromhex("4885f6740f488bbb")
              + offset(0x1e0) + bytes.fromhex("31d2ff15") + struct.pack("<i", FREE - pc - 27)
              + b"\xc6\x83" + offset(0x1c1) + b"\0")
    for pc, index in [(0x5a778c0, 0x3c1), (0x5a77a0e, 0x1c0)]:
        check(pc, bytes.fromhex("0fb683") + offset(index))
    for pc, op, value in [(0x5a77f1f, "c683", 1), (0x5a78e55, "80bb", 0),
                          (0x5a78e6a, "c683", 0)]:
        check(pc, bytes.fromhex(op) + offset(0x141) + bytes([value]))
    return dict(routes=routes, poll_bytes=evidence)


def controls(root, row):
    good = bytes.fromhex(row["source"])
    checks = {}
    for case, size in [("plain", 915), ("split", 918), ("may_unwind", 983)]:
        obj = c.load(root / (case + ".o"))
        sec = c.section(obj, WORK)
        r = c.raw(obj, sec)
        if not (len(sec.data()) == size and sec.data() != good):
            raise AssertionError()
        if case == "split":
            delta = [i for i, (a, b) in enumerate(zip(good, sec.data(), strict=True)) if a != b]
            if not (delta == [326, 344, 520, 532]):
                raise AssertionError()
            if not (all(good[i] - sec.data()[i] == 16 for i in delta)):
                raise AssertionError()
            if not (r["fields"] == row["fields"]):
                raise AssertionError()
            if not (all(not o <= i < o+4 for o, *_ in r["fields"] for i in delta)):
                raise AssertionError()
            r["differences"] = delta
        r["lsda"] = obj.get_section_by_name(".gcc_except_table." + r["symbol"]).data().hex()
        checks[case] = r
        print(case, size, "rejected", r.get("differences", []))
    return checks


def loaded(root, old, img, frames, row):
    # Compare both ThinLTO definitions. Keep the full names, including local
    # promotion suffixes. Only compare the Rust part across separate builds.
    fields = old["unequal"]["loaded_fields"]
    baseline = fields[:3] + fields[4:]
    vec = old["windows"][hex(ROWS)]
    opt = old["windows"][hex(OPT)]
    parts = {}
    for unit in (0, 2, 3):
        path, = (root / "loaded").glob(f"tasks.tasks.*-cgu.{unit}.rcgu.o")
        obj = c.load(path)
        parts[unit] = {}
        for a in ([ROWS] if unit == 2 else [WORK, OPT]):
            if a == ROWS:
                sec = obj.get_section_by_name(".text." + vec["symbol"])
                sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(vec["symbol"])
                if not (obj.get_section(sym["st_shndx"]).name == sec.name):
                    raise AssertionError()
                if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
                    raise AssertionError()
            else:
                sec = c.section(obj, a)
            r = c.raw(obj, sec)
            expected = {WORK:row, OPT:opt, ROWS:vec}[a]
            if not (r["source"] == expected["source"]):
                raise AssertionError()
            for x, y in zip(r["fields"], baseline if a == WORK else expected["fields"], strict=True):
                if not (x[3].split(".llvm.")[0] == y[3].split(".llvm.")[0]):
                    raise AssertionError()
                if a != WORK:
                    if not (x[:3] == y[:3]):
                        raise AssertionError()
            if a == WORK:
                if not ([x[:3] for x in r["fields"]] == [x[:3] for x in row["fields"]]):
                    raise AssertionError()
            u = c.unwind(img, obj, sec, frames[a])
            if not (u["same_fixed"] and u["lsda_hex"] == expected["unwind"]["lsda_hex"]):
                raise AssertionError()
            parts[unit][a] = dict(symbol=r["symbol"], fields=r["fields"], unwind=u)
    for unit in (0, 3):
        links = dict(zip(row["links"], parts[unit][WORK]["fields"], strict=True))
        if not (links[OPT][3] == parts[unit][OPT]["symbol"]):
            raise AssertionError()
        if not (links[ROWS][3] == parts[unit][OPT]["fields"][0][3] == parts[2][ROWS]["symbol"]):
            raise AssertionError()
    print("Loaded work copies 2, option copies 2, common vector 1")
    return parts


def inventory(root, prior, ends):
    previous = c.sha(prior.read_bytes())
    if not (previous == "17560e434de1464a99cab840ec3cb88c9bc2ab23569e2b3176917e0afc3b9deb"):
        raise AssertionError()
    out = io.StringIO()
    counts = {}
    last = size = 0
    with prior.open() as fp:
        source = csv.DictReader(fp, delimiter="\t")
        writer = csv.DictWriter(out, fieldnames=source.fieldnames, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        for r in source:
            a = int(r["start"], 16)
            if not (last <= a < int(r["end"], 16) == ends[a]):
                raise AssertionError()
            last = ends[a]
            size += last - a
            if a == WORK:
                if not (r["component"] == "consensus" and r["review_status"] == "extent"):
                    raise AssertionError()
                r.update(review_status="reloc", window_or_packet="RE-001-node115-consensus-read-drop/records.json")
            counts.setdefault(r["component"], Counter())[r["review_status"]] += 1
            writer.writerow(r)
    total = sum(counts.values(), Counter())
    if not (counts["consensus"] == Counter(raw=170, reloc=499, extent=1, open=37)):
        raise AssertionError()
    if not (total == Counter(raw=1372, reloc=8414, extent=16, placed=2, open=271)):
        raise AssertionError()
    data = out.getvalue().encode()
    (root / "members.tsv").write_bytes(data)
    print("review", sum(total.values()), size, sorted(total.items()), c.sha(data))
    return dict(previous=previous, sha256=c.sha(data), counts=counts, bytes=size)


def measure(root, prior):
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA):
        raise AssertionError()
    if not (c.sha((CHAIN / "records.json").read_bytes()) == "0808baec5722c89b05d9e8064418c8b6bed7eaf8b09cf4f2564ccf0539a61c82"):
        raise AssertionError()
    old = json.loads((CHAIN / "records.json").read_bytes())
    ends = dict(c.load_fdes(img.data))
    frames = {r["start"]:dict(r, end=ends[r["start"]]) for r in c.eh_frame_records(img.data)[1]
              if r["start"] in c.KEY}
    print("node 115", c.SHA)
    # In this single-unit object the rows helper is local Rows::drop.
    # Both paths now use one FREE, removing field 3 from the earlier list.
    if not (OBJECT[3] == FREE):
        raise AssertionError()
    opt_key, vec_key = c.KEY[OPT], c.KEY[ROWS]
    c.EDGES[WORK] = OBJECT[:3] + OBJECT[4:]
    c.KEY[OPT] = "core..option..Option$LT$tasks..Rows"
    c.KEY.pop(ROWS)
    obj = c.load(root / "normal.o")
    names = {}
    rows = {a:c.complete(img, ends, frames, obj, a, names)
            for a in (WORK, c.TASK, c.LIMIT, c.REPORT, c.OUTER, LINKS)}
    c.KEY[OPT], c.KEY[ROWS] = opt_key, vec_key
    row = rows[WORK]
    if not (row["full"] == [WORK] and len(row["fixed_hits"]) == 1 and row["same_size"] == 12):
        raise AssertionError()
    if not (len(set(names.values())) == len(names)):
        raise AssertionError()
    prev = old["unequal"]["fields"]
    for d, x, y in zip(row["links"], row["fields"], prev[:3] + prev[4:], strict=True):
        if d == ROWS:
            if not (x[3].rsplit("17h", 1)[0] == y[3].rsplit("17h", 1)[0]):
                raise AssertionError()
        else:
            if not (x[3] == y[3]):
                raise AssertionError()
    for a in rows.keys() - {WORK}:
        if not (rows[a]["source"] == old["windows"][hex(a)]["source"]):
            raise AssertionError()
    tab = bytes.fromhex(row["unwind"]["lsda_hex"])
    src, _, pads = decode(bytes.fromhex(row["source"]), tab,
                          dict(zip([x[0] for x in row["fields"]], row["links"], strict=True)))
    target, _, _ = decode(bytes.fromhex(row["target"]), tab)
    if not (src == target and len(src) == 200 and len(pads) == 18):
        raise AssertionError()
    print("identical decoded graphs", len(src), "instructions", len(pads), "LSDA entries")
    return dict(target=c.SHA, windows={hex(WORK):row}, controls=controls(root, row),
                envelope={hex(a):v["fields"] for a,v in rows.items() if a != WORK},
                loaded=loaded(root, old, img, frames, row), evidence=caller(img, ends),
                inventory=inventory(root, prior, ends))


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    result = measure(Path(sys.argv[1]), Path(sys.argv[2]))
    data = json.dumps(result, indent=2, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if sys.argv[3:] == ["--write"]:
        path.write_text(data)
    else:
        if not (path.read_text() == data):
            raise AssertionError()
