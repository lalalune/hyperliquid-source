"""Why 42 second-level fields failed the unchanged classifier. No reclassification."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

import check as c
from check import require


def explain(target, f, edge):
    ref = f["compiled"]
    va = int(f["to"], 16)
    if "location" in ref:
        ours, line, col = ref["location"]
        path, expect, column = target.location(va)
        tail = c.refs.path_tail(path)
        suffix = ours.rsplit("/index.crates.io-1949cf8c6b5b557f/", 1)[-1]
        require(c.refs.path_tail("./vendor/"+suffix) == tail, "different crate or source suffix")
        desc = f"{tail} {line}:{col} vs {expect}:{column}"
        return ("path" if (line, col) == (expect, column) else "position"), desc
    if "data" in ref:
        n = len(bytes.fromhex(ref["data"]))
        slots = [(i, 8) for i in ref["pointers"]]
        raw = c.mask(bytes.fromhex(ref["data"]), slots)
        require(c.mask(target.read(va, n), slots) == raw, "changed bytes outside pointers")
        require(all(va+i in target.node.pointer for i, _ in slots), "node pointer slots")
        return "table", f"{n} bytes, pointer slots: {len(slots)}"
    node_n = target.elf.fdes[va]["end"] - va
    if "undefined" in ref:
        require(edge["symbol"] == ref["undefined"] and node_n == edge["size"] and
                c.digest(target.elf.body(va, node_n)) == edge["sha256"], "native linked text")
        return "raw", f'{edge["symbol"]}, {node_n} bytes'
    n = ref["size"]
    fields = edge["tls"]["fields"] if "tls" in edge else [[a, 4] for a in ref["fields"]]
    choices = sorted(i for i, frame in target.elf.fdes.items() if frame["end"] == i+n and
                     c.digest(c.mask(target.elf.body(i, n), fields)) == ref["sha256"])
    if "tls" in edge:
        c.check_tls(target, f, edge)
        require(choices == [va], "TLS candidate")
        return "TLS", f"{n} bytes, unique masked body with GD to LE"
    if f["class"] == "callees":
        require(va in choices, "callee mask")
        status = "callees"
    else:
        require(va not in choices, "unexpected mask agreement")
        status = "elsewhere" if choices else "absent"
    return status, f"{n} vs {node_n} bytes, {len(choices)} candidates " + " ".join(map(hex, choices))


def table(target, pair, self_test):
    groups, count = defaultdict(list), Counter()
    for p in pair:
        c.replay(target, p)
        for child in p["children"]:
            row = child["record"]
            for f, e in zip(row["fields"], child["live"]["edges"], strict=True):
                if f["class"] in c.refs.SAME:
                    continue
                mode, note = explain(target, f, e)
                if self_test and mode == "raw":
                    try:
                        explain(target, f, dict(e, sha256="0"*64))
                    except ValueError as exc:
                        require(str(exc) == "native linked text", "wrong native control")
                    else:
                        raise ValueError("damaged native digest accepted")
                key = row["start"], f["to"], f["class"], mode, note.rstrip()
                groups[key].append(hex(f["offset"]))
                count[mode] += 1
    require(sum(count.values()) == 42 and count["raw"] == 3, "original secondary scope")
    print("42 unresolved helper fields:", dict(count))
    if self_test:
        print("PASS three damaged native digests refused")
    lines = ["helper\tnode\tclass\tfields\tdiagnostic\treason"]
    for (helper, dest, cls, mode, note), fields in groups.items():
        lines.append("\t".join([helper, dest, cls, ",".join(fields), mode, note]))
    return "\n".join(lines) + "\n"


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--built", type=Path)
    args.add_argument("--self-test", action="store_true")
    opts = args.parse_args()
    t = c.refs.Target()
    c.baseline(t)
    if opts.built:
        pair = [c.load(opts.built/"primary"/k/"capture.json") for k in ("visitor", "admission")]
        (opts.built/"evidence/residuals.tsv").write_text(table(t, pair, opts.self_test), encoding="utf-8")
    else:
        require(table(t, c.recorded()[0], opts.self_test) == (c.HERE/"residuals.tsv").read_text(encoding="utf-8"), "residuals.tsv")


if __name__ == "__main__":
    main()
