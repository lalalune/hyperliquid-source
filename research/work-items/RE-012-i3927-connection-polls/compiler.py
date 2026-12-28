# SPDX-License-Identifier: MIT
"""RE-012 #3927. Rebuild the two boxed gossip futures without running them."""
import json
from pathlib import Path
import re
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
ADMISSION = HERE.parent / "RE-012-i3927-connection-admission"
W = runpy.run_path(str(ADMISSION / "witness.py"))
require = W["require"]
OPTIONS = ["-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
           "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic",
           "-filetype=obj"]


def rotate(body):
    # Put the second channel's scalar after its pointers and the first
    # channel's scalar. All four values join the same two predecessors.
    lines = body.splitlines(keepends=True)
    first, = [i for i, s in enumerate(lines) if s.startswith("  %153 = phi ")]
    for i, (ty, val) in enumerate((("i64", 149), ("ptr", 142), ("ptr", 135), ("i64", 132))):
        require(lines[first+i] == f"  %{153+i} = phi {ty} [ %{val}, %147 ], [ undef, %93 ]\n",
                "channel PHI")
    lines.insert(first+3, lines.pop(first))
    ids = {"153": "156", "154": "153", "155": "154", "156": "155"}
    return re.sub(r"%(\d+)\b", lambda m: "%" + ids.get(m[1], m[1]), "".join(lines))


def forward(body, slot, value, reload):
    # Only the initializer, reload, lifetime markers and final drop may
    # reference this stack cell. The saved pointer cannot have changed.
    refs = [line.strip() for line in body.splitlines() if re.search(fr"%{slot}\b", line)
            and not line.lstrip().startswith(";")]
    require(len(refs) == 6 + (slot == 27) and refs[0] == f"%{slot} = alloca [8 x i8], align 8"
            and "lifetime.start" in refs[1] and refs[2].split(", !")[0] == f"store ptr %{value}, ptr %{slot}, align 8"
            and sum("lifetime.end" in s for s in refs) == 1 + (slot == 27)
            and any(s.startswith(f"%{reload} = load ptr, ptr %{slot}, align 8,") for s in refs)
            and any("9drop_slow" in s for s in refs), "Arc stack cell")
    old = f"atomicrmw sub ptr %{reload}, i64 1 release"
    require(body.count(old) == 1, "Arc decrement")
    return body.replace(old, f"atomicrmw sub ptr %{value}, i64 1 release")


def cleanup(body):
    # The two shorter exception paths reach 474 through PHIs and
    # lifetime.end hints only. Use its existing landing pad for all three.
    for block, successor in ((449, 451), (451, 469), (464, 469), (469, 474), (476, 474)):
        lines = body.split(f"\n{block}:", 1)[1].split("\n\n", 1)[0].splitlines()[1:]
        require(lines[-1].strip() == f"br label %{successor}" and
                all(" = landingpad " in s or " = phi " in s or s.strip() == "cleanup"
                    or "@llvm.lifetime.end" in s for s in lines[:-1]), "exception path")
    require(body.count("unwind label %449") == 2 and body.count("unwind label %464") == 1,
            "cleanup callers")
    body = re.sub(r"unwind label %(449|464)\b", "unwind label %476", body)
    # Give the inner lock, log, per-connection config and stream cleanup
    # their own copy of the same non-returning double-panic handler.
    handler = body.split("\n185:", 1)[1].split("\n", 1)[1].split("\n\n", 1)[0]
    require("panic_in_cleanup()" in handler and handler.endswith("\n  unreachable"), "abort")
    pad = ("\nabort.inner:\n  %exception = landingpad { ptr, i32 }\n"
           "          filter [0 x ptr] zeroinitializer\n" + handler + "\n\n")
    lo, split, hi = (body.index(f"\n{i}:") for i in (361, 476, 487))
    inner = body[lo:split] + pad + body[split:hi]
    require(re.findall(r"to label %(\d+) unwind label %183", inner) == ["361", "468", "485", "474"],
            "inner cleanup")
    return body[:lo] + inner.replace("unwind label %183", "unwind label %abort.inner") + body[hi:]


def adjust(body, label):
    body = forward(rotate(body), 17, 51, 88)
    if label == "5":
        body = forward(body, 27, 47, 187)
    return cleanup(body)


def emit(folder, objects):
    tuned = W["extract"](objects)
    prior = json.loads((ADMISSION / "compiler.json").read_bytes())
    require(tuned == prior["tuned"], "admission input changed")
    names = {v["methods"][1]["name"]: k for k, v in tuned.items()}
    result = {}
    for path in objects:
        bc = path.with_suffix(".thin-lto-after-pm.bc")
        src = subprocess.check_output(["llvm-dis", "-o", "-", bc], text=True)
        matches = list(re.finditer(r"^define [^\n]*5serve28_[^\n]+\n.*?^}", src, re.M | re.S))
        if not matches:
            continue
        labels = {}
        for m in matches:
            name, = [n for n in names if n in m[0]]
            label = names[name]
            labels[name] = label
            src = src.replace(m[0], adjust(m[0], label))
        ll, output = folder / "listeners.ll", folder / "listeners.o"
        ll.write_text(src)
        subprocess.run(["opt", "-passes=verify", "-disable-output", ll], check=True)
        subprocess.run(["llc", *OPTIONS, ll, "-o", output], check=True)
        obj = W["Object"](output.read_bytes())
        for fn in obj.functions():
            if fn[0][0] not in labels:
                continue
            label = labels[fn[0][0]]
            require(label not in result and fn[2] == 0 and len(obj.section(fn[1])) == fn[3],
                    "listener section")
            item = W["PROBE"]["function"](obj, fn)
            item["unwind"] = W["PROBE"]["unwind"](obj.frame(fn[1], fn[2]))
            result[label] = item
    require(set(result) == {"5", "6"}, "listener pair")
    return dict(sorted(result.items()))


def rebuild(folder):
    W["stage"](folder)
    base = W["compile_one"](folder, [])
    return emit(folder, W["compile_one"](folder, W["attributes"](base)))
