"""Builds the open functions of this packet and reports how far they are from the node. Static; nothing is executed.

near.py   exits 1 if an open function became equal (then move it to cases.json)
"""
import difflib, re, subprocess, tempfile
from pathlib import Path
import verify as V

READS = "../RE-015-i3921-profiled-reads-r2%s-115/harness/Cargo.toml"
BUILDS = {"tables, 8 units": dict(manifest="tables/Cargo.toml", units=8), "tables, 16 units": dict(manifest="tables/Cargo.toml"),
          "r2a harness": dict(manifest=READS % "a"), "r2c harness": dict(manifest=READS % "c")}
OPEN = [("0x2370ff0", "9positions3Row.*SpecFromIterNested", "tables, 8 units"),
        ("0x2370ff0", "9positions3Row.*SpecFromIterNested", "tables, 16 units"),
        ("0x2c80a40", "8outcomes4rows0", "tables, 16 units"),
        ("0x2a37270", "^_RNCINvM.*r_2a37270", "r2a harness"),
        ("0x2a57250", "^_RNCINvM.*r_2a57250", "r2c harness")]


def dis(body):
    """Instruction texts with branch destinations and RIP displacements left out."""
    with tempfile.NamedTemporaryFile() as f:
        Path(f.name).write_bytes(body)
        text = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", "-Mintel", "--no-show-raw-insn", f.name],
                              check=True, capture_output=True, text=True).stdout
    rows = [re.match(r"\s*([0-9a-f]+):\s+(.*?)\s*(#.*)?$", x) for x in text.splitlines()[7:]]
    return [(int(m[1], 16), re.sub(r"^(call|j\w+)\s+0x\S+", r"\1", re.sub(r"\[rip[^\]]*\]", "[rip]", re.sub(r"\s+", " ", m[2]))))
            for m in rows if m]


def main():
    node, built, equal = V.Node(), {}, 0
    for a, symbol, name in OPEN:
        if name not in built:
            V.DOC["builds"] = {name.replace(", ", "-").replace(" ", "-"): BUILDS[name]}
            built[name] = V.rebuild(next(iter(V.DOC["builds"])))
        va = int(a, 16)
        f = V.pick(built[name], dict(symbol=symbol, bytes=node.extent(va)))
        body = node.read(va, node.extent(va))
        _, cfi, lsda, aug = node.func(va, len(f["lsda"]))
        x, y = dis(body), dis(f["body"])
        ops = [o for o in difflib.SequenceMatcher(None, [i[1] for i in x], [i[1] for i in y], autojunk=False).get_opcodes() if o[0] != "equal"]
        same = (cfi, aug) == (f["cfi"], f["augmentation"]), lsda == f["lsda"]
        print(a, "(%s)" % name, "node", len(body), "bytes", len(x), "instructions; built", len(f["body"]), "bytes", len(y), "instructions;",
              len(ops), "differing runs,", sum(o[2] - o[1] for o in ops), "node and", sum(o[4] - o[3] for o in ops), "built instructions in them; unwind",
              "equal" if same[0] else "different", "; exception table", "equal" if same[1] else "different")
        if len(body) == len(f["body"]):
            rel = {k for r in f["rel"] for k in range(r["offset"], r["offset"] + 4)}
            d = sum(p != q and k not in rel for k, (p, q) in enumerate(zip(body, f["body"])))
            print("  fixed bytes that differ:", d)
            equal += not d
        for o in ops[:2]:
            show = lambda z, i, j: " ; ".join(t for _, t in z[i:j][:3]) or "-"
            print("  at +%#x: node \"%s\", built \"%s\"" % (x[min(o[1], len(x) - 1)][0], show(x, o[1], o[2]), show(y, o[3], o[4])))
    raise SystemExit(1 if equal else 0)


if __name__ == "__main__":
    main()
