"""RE-001 #11389. Compare the serde_json reader of BTreeSet<(Address, Time)> built by build.sh with #115 0x1e3c060.

compare.py                 check the #115 side recorded in compare.json (callers, callees, digest) and the recorded diff
compare.py OUT1 OUT2       extract the compiled function from two builds (they must agree), compare, check compare.json
compare.py OUT1 OUT2 --write   also rewrite compare.json
Instructions are compared after replacing immediates, displacements and branch or call targets with N / T.
"""
from pathlib import Path
import argparse, difflib, glob, hashlib, json, re, subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1e3c060, 0x1e3c722
CALLER = (0x1dd1000, 0x1dd1488, 0x1dd1300)
CALLEES = {0x243d6e0: "BTreeMap<(Address, Time), SetValZST>::insert",
           0x1e3e180: "deserialize_str (Address, hex)", 0x1e3e040: "Time element reader",
           0x1dbe700: "SeqAccess::has_next_element", 0x1d77cf0: "Deserializer::end_seq",
           0x246fa80: "BTreeMap drop", 0x2cf8390: "Error::fix_position"}
SYMBOL = re.compile(r"15deserialize_seqINtNvXs[0-9a-z]+_NtB[0-9a-z]+_5implsINtNtNtNtCs[0-9A-Za-z_]+5alloc11collections5btree3set8BTreeSetpE"
                    r".*SeqVisitorTNtCs[0-9A-Za-z_]+16alt_state_decode7AddressNtB[0-9a-z]+_4TimeEEE")


def require(ok, what):
    if not ok:
        raise ValueError(what)


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"\s+[0-9a-f]+:\s+(.*)", line)
        if not m:
            continue
        s = re.sub(r"<[^>]*>", "", re.sub(r"\s+#.*", "", m.group(1)))
        s = re.sub(r"^(j[a-z]+|call)\s+[0-9a-f]+\s*$", r"\1 T", s)
        out.append(re.sub(r"0x[0-9a-f]+", "N", s).strip())
    return out


def objdump(*args):
    return subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", *args],
                          capture_output=True, text=True, check=True).stdout


def node_side():
    data = BIN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    text = objdump(f"--start-address={START:#x}", f"--stop-address={END:#x}", str(BIN))
    calls = sorted({int(m, 16) for m in re.findall(r"call\s+([0-9a-f]+)", text)})
    near = objdump(f"--start-address={CALLER[0]:#x}", f"--stop-address={CALLER[1]:#x}", str(BIN))
    site = [int(a, 16) for a, d in re.findall(r"\s([0-9a-f]+):\s+call\s+([0-9a-f]+)", near) if int(d, 16) == START]
    return dict(start=START, end=END, insns=len(norm(text)), direct_calls=[f"{c:#x}" for c in calls],
                caller_site=[f"{s:#x}" for s in site]), norm(text)


def compiled(out):
    objs = sorted(glob.glob(f"{out}/target/release/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o"))
    hits = []
    for o in objs:
        for line in subprocess.run(["nm", "-S", o], capture_output=True, text=True, check=True).stdout.splitlines():
            f = line.split()
            if len(f) == 4 and f[2] in "Tt" and SYMBOL.search(f[3]) and "StrRead" in f[3]:
                hits.append((o, f[3], int(f[1], 16)))
    require(len(hits) == 1, f"one compiled reader, found {len(hits)}")
    o, sym, size = hits[0]
    ins = norm(objdump(f"--disassemble={sym}", o))
    return dict(size=size, insns=len(ins), sha256=hashlib.sha256("\n".join(ins).encode()).hexdigest()), ins


def compare(ours, theirs):
    sm = difflib.SequenceMatcher(None, ours, theirs, autojunk=False)
    hunks = [dict(op=op, ours=ours[a:b], node115=theirs[c:d], at_ours=a, at_node115=c)
             for op, a, b, c, d in sm.get_opcodes() if op != "equal"]
    return round(sm.ratio(), 6), hunks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("builds", nargs="*")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    node, theirs = node_side()
    require(node["caller_site"] == [f"{CALLER[2]:#x}"], "0x1dd1000 calls 0x1e3c060 once at 0x1dd1300")
    for c in CALLEES:
        require(f"{c:#x}" in node["direct_calls"], f"0x1e3c060 calls {c:#x}")
    path = HERE / "compare.json"
    if a.builds:
        runs = [compiled(b) for b in a.builds]
        require(all(r == runs[0] for r in runs), "object drift between builds")
        info, ours = runs[0]
        ratio, hunks = compare(ours, theirs)
        doc = dict(target_sha256=SHA, node115=node, callees={f"{k:#x}": v for k, v in CALLEES.items()},
                   compiled=info, node115_size=END - START, ratio=ratio, hunks=hunks, builds=len(a.builds))
        if a.write:
            require(len(set(a.builds)) == 2, "two builds required")
            path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        rec = json.loads(path.read_text(encoding="utf-8"))
        require({k: v for k, v in rec.items() if k != "builds"} == {k: v for k, v in doc.items() if k != "builds"}, "compare.json drift")
    rec = json.loads(path.read_text(encoding="utf-8"))
    require(rec["node115"] == node and rec["target_sha256"] == SHA, "node115 side drift")
    require(rec["node115"]["insns"] == len(theirs), "instruction count")
    print(HERE.name, SHA, "builds", len(a.builds))
    print("node115", hex(START), END - START, "B", len(theirs), "insns; compiled", rec["compiled"]["size"], "B",
          rec["compiled"]["insns"], "insns; ratio", rec["ratio"], "; hunks", len(rec["hunks"]))
    for h in rec["hunks"]:
        print(" ", h["op"], "ours@", h["at_ours"], h["ours"], "node115@", h["at_node115"], h["node115"])


if __name__ == "__main__":
    main()
