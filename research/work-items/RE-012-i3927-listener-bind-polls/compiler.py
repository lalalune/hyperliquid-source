# SPDX-License-Identifier: MIT
"""Build the earlier Rust probes and reorder only independent SSA joins."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PAIR = HERE.parent / "RE-012-i3927-bind-poll-consumers"
sys.path.insert(0, str(PAIR))
import rebuild
from rebuild import uc
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
require = uc.require

POLL = "8Listener13bind_wildcard28_"
# The same driver and descriptor pair crosses six joins. At the last
# join %363 is the driver load and %364 is the descriptor load.
PAIRS = (107, 122, 240, 275, 290, 376)
OPTIONS = ["-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
           "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic",
           "-filetype=obj"]


def reorder(body):
    lines = body.splitlines(keepends=True)
    mapping = {}
    for driver in PAIRS:
        socket = driver + 1
        k, = [i for i, line in enumerate(lines) if line.startswith(f"  %{driver} = phi i64 ")]
        require(lines[k+1].startswith(f"  %{socket} = phi i32 "), "missing socket PHI")
        # Every predecessor and incoming value must correspond. The two
        # loads at the final join come from consecutive SSA definitions.
        def incoming(line):
            return re.findall(r"\[ (undef|%\d+), (%\d+) \]", line)
        a, b = incoming(lines[k]), incoming(lines[k+1])
        require(len(a) == len(b) == 2 and
                [(v if v == "undef" else "%" + str(int(v[1:])+1), pred) for v, pred in a] == b,
                "mismatched PHI edges")
        lines[k], lines[k+1] = lines[k+1], lines[k]
        mapping.update({driver: socket, socket: driver})
    # LLVM requires consecutive unnamed identifiers. Rename every use
    # consistently, without moving any load, store or terminator.
    return re.sub(r"%(\d+)\b", lambda m: "%" + str(mapping.get(int(m[1]), m[1])), "".join(lines))


def extract(obj):
    fn, = [f for f in obj.functions() if POLL in f[0][0]]
    _, sec, start, size = fn
    require(start == 0 and len(obj.section(sec)) == size, "function extent")
    item = W["function"](obj, fn)
    item["unwind"] = W["unwind"](obj.frame(sec, 0))
    data = {}
    for field in item["fields"]:
        symbol = field["symbol"]
        if field["kind"] != 2 or symbol in data:
            continue
        _, idx, _ = obj.relocations(sec)[field["offset"]]
        _, _, section, pos, n = obj.syms[idx]
        if not section or not obj.section_name(section).startswith(".rodata"):
            continue
        raw = obj.section(section)
        payload = raw[pos:pos+n] if n else raw[pos:]
        if symbol == ".rodata." + item["name"]:
            require(payload == bytes(84), "switch input")
            cells = []
            for off, (kind, sym, addend) in sorted(obj.relocations(section).items()):
                require(off == 4*len(cells) and kind == 2 and obj.syms[sym][2:4] == (sec, 0),
                        "table relocation")
                cells.append(addend)
            item["cells"] = cells
        else:
            require(not obj.relocations(section), "literal relocations")
            data[symbol] = payload.hex()
    item["literals"] = data
    return item


def imports(src, item):
    types = {}
    for f in item["fields"]:
        name = f["symbol"]
        if name.startswith("anon."):
            definition, = [line.split(" = ", 1)[1] for line in src.splitlines()
                           if line.startswith("@" + name + " = ")]
            types[name] = definition
    require(len(types) == 4, "anonymous imports")
    return types


def check_rebuild(before, after):
    """Allow path-dependent compiler identifiers only, bijectively."""
    def stem(name):
        s = re.sub(r"17h[0-9a-f]{16}E", "17h#E", name)
        s = re.sub(r"\.llvm\.\d+$", ".llvm.#", s)
        s = re.sub(r"^anon\.[0-9a-f]{32}\.\d+\.", "anon.#.#.", s)
        return re.sub(r"Lanon\.[0-9a-f]{32}\.", "Lanon.#.", s)

    names = {after["name"]: before["name"]}
    for a, b in zip(before["fields"], after["fields"], strict=True):
        require(names.setdefault(b["symbol"], a["symbol"]) == a["symbol"], "symbol mapping")
    require(len(set(names.values())) == len(names) == 52 and
            all(stem(a) == stem(b) for a, b in names.items()), "symbol identity")
    copy = dict(after, name=names[after["name"]],
                fields=[dict(f, symbol=names[f["symbol"]]) for f in after["fields"]])
    for k in ("literals", "imports"):
        copy[k] = {names[name]: value for name, value in after[k].items()}
    require(copy == before, "compiler replay")


def build(folder):
    rebuild.rebuild(folder)
    matches = []
    for path in sorted(folder.glob("out/release/deps/listen_bind-*.listen_bind*.thin-lto-after-pm.bc")):
        src = subprocess.check_output(["llvm-dis", path, "-o", "-"]).decode()
        for match in re.finditer(r"^define [^\n]*" + POLL + r".*?^}", src, flags=re.M | re.S):
            matches.append((src, match[0]))
    (src, body), = matches
    return emit(folder, src, body)


def separate_sentinel(body):
    # At this join rustc has folded two tests using the valid allocation
    # range. Recover A's distinct tests, retaining the existing free block.
    old = """  %453 = load i64, ptr %452, align 8, !range !224, !noundef !12
  %454 = icmp sgt i64 %453, 0
  br i1 %454, label %455, label %396"""
    new = """  %453 = load i64, ptr %452, align 8, !noundef !12
  %none = icmp eq i64 %453, -9223372036854775808
  br i1 %none, label %396, label %some

some:
  %454 = icmp ne i64 %453, 0
  br i1 %454, label %455, label %396"""
    require(body.count(old) == 1, "capacity test")
    return body.replace(old, new)


def emit(folder, src, body):
    require("!224 = !{i64 0, i64 -9223372036854775807}" in src, "capacity range")
    result = {}
    joined = reorder(body)
    for name, fn, options in (("original", body, []), ("B", joined, []),
                              ("A", separate_sentinel(joined), ["-tail-dup-size=1"])):
        path = folder / (name + ".o")
        subprocess.run(["llc", *OPTIONS, *options, "-o", path],
                       input=src.replace(body, fn).encode(), check=True)
        item = extract(uc.Object(path.read_bytes()))
        item["imports"] = imports(src, item)
        code = bytes.fromhex(item["body"])
        print(name, len(code), sha256(code).hexdigest())
        if name == "original":
            require(code == (PAIR / "linuxpair.bin").read_bytes(), "LLVM replay of rustc")
            original = item
            continue
        # A has two separate resume calls. Check all other relocations
        # with their multiplicities, including kinds and addends, against the original.
        def refs(record):
            return [(f["symbol"], f["kind"], f["addend"]) for f in record["fields"]
                    if f["symbol"] != "_Unwind_Resume"]
        require(Counter(refs(item)) == Counter(refs(original)) and item["literals"] == original["literals"],
                "changed symbols or literal data")
        result[name] = item
    return result
