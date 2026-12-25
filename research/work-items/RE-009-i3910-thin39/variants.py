"""Build controls and secondary checks. No alternate bytes enter the nine predictions."""
import json

from byte_progress import compare
from capture import ANY, HERE, SPAWN, TRACE, WRITE, check, encode, frame, sha, u
from predict import align


def extract_variants(directory):
    out = {}
    for profile in ("one", "two", "four", "noargs", "reduced"):
        std = profile in ("noargs", "reduced")
        pattern = "*.std-*.o" if std else "*.anyhow.*.o"
        data = {}
        for p in sorted((directory/profile/"objects").glob(pattern)):
            o = u.Object(p.read_bytes())
            identity = dict(file=p.name, sha256=sha(o.data))
            if profile == "noargs":
                seq = []
                for i in range(len(o.sh)):
                    name = o.section_name(i)
                    if name.startswith(".bss.") and ("8ENV_LOCK" in name or seq):
                        seq.append([name, o.sh[i][5], o.sh[i][8]])
                        if "PREV_ALLOC_FAILURE" in name:
                            break
                data["layout"] = dict(unit=identity, sections=seq)
            pick = {"ErrorImpl$GT$5debug": "debug"}
            if profile == "one":
                pick.update({"3fmt5Write10write_char": "write_char", "3fmt5Write9write_str": "write_str"})
            if std:
                pick = {"common7Command5spawn": "spawn", "fs5write5inner": "write",
                        "9Backtrace7capture": "capture"}
            for names, i, off, n in o.functions():
                for token, label in pick.items():
                    if not any(token in name for name in names) or (label.startswith("write_") and "5alloc6string" not in names[0]):
                        continue
                    check(not off and n == len(o.section(i)) and label not in data, f"variant section {profile} {names}")
                    fields = [[k, kind, delta, o.symbol(ref)] for k, (kind, ref, delta) in
                              sorted(o.relocations(i).items())]
                    row = data[label] = dict(unit=identity, symbol=names, section=i, size=n,
                                             sha256=sha(o.section(i)), field_count=len(fields))
                    if not std:
                        row.update(fields=fields, unwind=frame(o.frame(i, 0)))
                    if label in ("write_char", "write_str"):
                        row["raw"] = o.section(i).hex()
        out[profile] = data
    return out


def controls(obj, notes, elf, directory=None):
    variants = json.loads((HERE/"variants.json").read_bytes())
    if directory:
        check(variants == extract_variants(directory), "fresh variant extraction")
    for case, group in variants.items():
        log = (HERE/"variants.log").read_text().splitlines()
        for row in group.values():
            v = row["unit"]
            check(case+" "+v["sha256"]+"  "+v["file"] in log, "alternate object")
    def root(a):
        return obj["content"][obj["roots"][hex(a)]]
    check([variants[k]["debug"]["size"] for k in ("one", "two", "four")] == [1039, 1073, 1066],
          "anyhow sizes")
    exact = variants["two"]["debug"]
    check(exact["sha256"] == root(ANY)["sha256"] and exact["unwind"] == frame(elf.frame(ANY))
          and [r[:3] for r in exact["fields"]] == [r[:3] for r in root(ANY)["fields"]],
          "two-CGU identical body, RELA geometry and full unwind")
    methods = {}
    for k, name in ((24, "write_str"), (32, "write_char")):
        [placement] = [p for p in notes["write_method_controls"] if p["offset"] == k]
        rec = variants["one"][name]
        a, n = int(placement["target"], 16), rec["size"]
        check(placement["target_size"] == n and placement["size"] == n+11, "primary length dissent")
        code = bytes.fromhex(rec["raw"])
        check(sha(code) == rec["sha256"], "method section")
        fields = [dict(offset=k, kind=typ, addend=ad, width=4) for k, typ, ad, sym in rec["fields"]]
        found = compare(code, elf.body(a, n), fields)
        methods[name] = dict(section_size=n, target=hex(a), masked=found, fields=fields,
                             unwind_equal=rec["unwind"] == frame(elf.frame(a)))
    old = variants["noargs"]
    for k, a in (("spawn", SPAWN), ("write", WRITE), ("capture", TRACE)):
        check(old[k]["sha256"] == root(a)["sha256"], "same body with arg count discarded")
    layout = notes["bss"]
    pos = int(layout[0]["address"], 16)
    previous = []
    for name, size, alignment in old["layout"]["sections"]:
        pos = align(pos, alignment)
        previous.append([name, hex(pos)])
        pos += size
    check("PREV_ALLOC_FAILURE" in previous[-1][0] and int(previous[-1][1], 16)+8 ==
          int(layout[-1]["address"], 16) and len(layout) == len(previous)+1 and
          "4ARGC.0" in obj["content"][layout[2]["section"]]["name"], "missing ARGC control")
    check(variants["reduced"]["spawn"]["size"] == 10681 and
          variants["reduced"]["write"]["size"] == 641, "inlining controls")
    print("PASS compiler controls", "reduced 10681/641, noargs -8, anyhow 1039/1073/1066")
    for k, rec in methods.items():
        report = rec["masked"]
        print("INFO alternate", k, "size", rec["section_size"], "field-qualified",
              report["relocation_qualified"], "frame", rec["unwind_equal"])
    return dict(separate_methods=methods, noargs=previous, two_cgu_frame=True,
                variants_sha256=sha(encode(variants)))
