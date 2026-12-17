"""Probe the CWithdraw result temporary lifetime markers at the LLVM IR level.

Builds the cumulative withdraw_match source of variants.py to LLVM IR with the
parent flags, inserts llvm.lifetime.start/end calls for the alloca that
receives the cwithdraw result, lowers each probe with an llc from the same
LLVM major as rustc, and compares both inner routers with the variants.py
shape measure. The last probe also routes the SendToEvmWithData Disabled fold
into the send fold reply-tag phi. The raw_* probes instead run unoptimized rustc IR
through opt -O3 and llc and only move lifetime markers. Writes lifetime.json. Requires llc (LLVM_LLC, llc-MAJOR or
/usr/lib/llvm-MAJOR/bin/llc). This is an inference tool, not a source rebuild.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import variants
from variants import HERE, ROOT, H, verify, require

ROUTERS = ("direct", "timed")


def withdraw_source():
    text = variants.SOURCE.read_text()
    for name, edits, helper in variants.STEPS:
        for old, new in edits:
            require(text.count(old) == 1, name + ": transform anchor")
            text = text.replace(old, new)
        if helper:
            text += variants.HELPERS[helper].format(H=H)
    return text


def llvm_major():
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    return re.search(r"LLVM version: (\d+)", out).group(1)


def find_llc(major):
    for cand in (os.environ.get("LLVM_LLC"), "llc-" + major, "/usr/lib/llvm-%s/bin/llc" % major, "llc"):
        if cand and shutil.which(cand):
            ver = subprocess.check_output([cand, "--version"], text=True)
            if re.search(r"LLVM version %s\." % major, ver):
                return cand
    raise SystemExit("no llc for LLVM " + major)


def label_of(lines, i):
    while not re.match(r"^[^;\s].*:", lines[i]):
        i -= 1
    return i, lines[i].split(":")[0].strip()


def join_disabled(lines):
    """Send the Disabled fold (tag 0x92 at reply+16, tag 15) into the send fold reply-tag phi."""
    i = [k for k, l in enumerate(lines) if "store i16 146" in l]
    require(len(i) == 1, "one disabled store")
    i = i[0]
    _, disabled = label_of(lines, i)
    tail = lines[i + 1].strip().startswith("store i8 15") and lines[i + 2].strip().startswith("br label")
    require(tail, "disabled tail")
    k = [k for k, l in enumerate(lines) if "send_to_evm_with_data" in l and l.lstrip().startswith("call")]
    require(len(k) == 1, "one send call")
    p = next(j for j in range(k[0], k[0] + 30) if "phi i8" in lines[j])
    head, merge = label_of(lines, p)
    lines[p] += ", [ 15, %" + disabled + " ]"
    if "; preds = " in lines[head]:
        lines[head] += ", %" + disabled
    lines[i + 1] = ""
    lines[i + 2] = "  br label %" + merge
    return dict(disabled=disabled, merge=merge)


def patch(fn, mode):
    """Insert markers for the cwithdraw sret alloca in one router body."""
    lines = fn.split("\n")
    call = [i for i, l in enumerate(lines) if "9cwithdraw" in l and l.lstrip().startswith("call")]
    require(len(call) == 1, "one cwithdraw call")
    i = call[0]
    slot = re.search(r"dereferenceable\(112\) (%[\w.]+), ptr", lines[i]).group(1)
    require(not any("lifetime" in l and slot + ")" in l for l in lines), "slot already marked")
    join = None
    if mode.startswith("start_end_at_join"):
        j = next(k for k in range(i, i + 40) if lines[k].strip().startswith("br label"))
        join = lines[j].split("%")[-1].strip()
        k = [k for k, l in enumerate(lines) if l.startswith(join + ":")]
        require(len(k) == 1, "join label")
        lines.insert(k[0] + 1, "  call void @llvm.lifetime.end.p0(ptr nonnull %s)" % slot)
    if mode != "none":
        lines.insert(i, "  call void @llvm.lifetime.start.p0(ptr nonnull %s)" % slot)
    if mode.endswith("disabled_phi"):
        join = dict(withdraw_end=join, **join_disabled(lines))
    return "\n".join(lines), slot, join


def router_body(obj, router):
    name = [s for s in obj.functions if s[0].startswith("_ZN5roots8dispatch%d%s17h" % (len(router), router))]
    return obj.data[".text." + name[0][0]]


def raw_patch(fn, mode):
    """Marker moves on unoptimized rustc IR: w = CWithdraw start before call and end at the
    router join; e = send result end moved from the then-block to the if/else join."""
    lines = fn.split("\n")
    k = [k for k, l in enumerate(lines) if "send_to_evm_with_data" in l and l.lstrip().startswith("call")]
    require(len(k) == 1, "one send call")
    slot = re.search(r"dereferenceable\(112\) (%[\w.]+), ptr", lines[k[0]]).group(1)
    e = next(j for j in range(k[0], k[0] + 12) if "lifetime.end" in lines[j] and slot + ")" in lines[j])
    arm_join = lines[e + 1].split("%")[-1].strip()
    jj = [j for j, l in enumerate(lines) if l.startswith(arm_join + ":")]
    require(len(jj) == 1, "arm join")
    router_join = lines[jj[0] + 1].split("%")[-1].strip()
    if "e" in mode:
        lines[e] = ""
        lines.insert(jj[0] + 1, "  call void @llvm.lifetime.end.p0(ptr %s)" % slot)
    if "w" in mode:
        w = [k for k, l in enumerate(lines) if "9cwithdraw" in l and l.lstrip().startswith("call")]
        require(len(w) == 1, "one cwithdraw call")
        wslot = re.search(r"dereferenceable\(112\) (%[\w.]+), ptr", lines[w[0]]).group(1)
        require(not any("lifetime" in l and wslot + ")" in l for l in lines), "withdraw slot marked")
        lines.insert(w[0], "  call void @llvm.lifetime.start.p0(ptr %s)" % wslot)
        rj = [j for j, l in enumerate(lines) if l.startswith(router_join + ":")]
        require(len(rj) == 1, "router join")
        lines.insert(rj[0] + 1, "  call void @llvm.lifetime.end.p0(ptr %s)" % wslot)
    return "\n".join(lines), dict(send_slot=slot, arm_join=arm_join, router_join=router_join)


def raw_probes(temp, lib, llc, node):
    """Second pipeline: rustc -Cno-prepopulate-passes IR, then opt -O3, then llc."""
    opt = str(Path(llc).with_name("opt")) if "/" in llc else llc.replace("llc", "opt")
    ll = temp / "raw.ll"
    args = ["rustc", "--extern", "slots=" + str(lib)] + list(verify.FLAGS)
    subprocess.run(args + [temp / "roots.rs", "--crate-type=bin", "--emit=llvm-ir",
                           "-Cno-prepopulate-passes", "-o", ll], check=True)
    ir = ll.read_text()
    rows = []
    for mode in ("raw_none", "raw_w", "raw_we"):
        parts = re.split(r"(?m)^(?=define )", ir)
        notes = dict()
        for n, part in enumerate(parts):
            head = part.split("\n", 1)[0]
            for router in ROUTERS:
                if part.startswith("define") and ("8dispatch%d%s17h" % (len(router), router)) in head:
                    parts[n], notes[router] = raw_patch(part, mode[4:])
        require(sorted(notes) == sorted(ROUTERS), "routers found")
        pl, bc, obj = temp / (mode + ".ll"), temp / (mode + ".bc"), temp / (mode + ".o")
        pl.write_text("".join(parts))
        subprocess.run([opt, "-O3", pl, "-o", bc], check=True)
        subprocess.run([llc, "-O3", "-relocation-model=pic", "-function-sections", "-filetype=obj", bc, "-o", obj],
                       check=True)
        o = verify.Object(obj.read_bytes())
        row = dict(mode=mode, ir_sha256=sha256(pl.read_bytes()).hexdigest(), markers=notes)
        for router in ROUTERS:
            start, _, size = verify.SWITCHES[router]
            target = node.blob[node.offset(start):node.offset(start) + size]
            row[router] = variants.compare(target, router_body(o, router), start)
        rows.append(row)
    return rows


def main():
    major = llvm_major()
    llc = find_llc(major)
    node = verify.read_target(verify.NODE.read_bytes())
    text = withdraw_source()
    rows = []
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        temp = Path(temp)
        variants.build(text, temp)
        lib = temp / "libslots.rlib"
        ll = temp / "roots.ll"
        args = ["rustc", "--extern", "slots=" + str(lib)] + list(verify.FLAGS)
        subprocess.run(args + [temp / "roots.rs", "--crate-type=bin", "--emit=llvm-ir", "-o", ll], check=True)
        ir = ll.read_text()
        for mode in ("none", "start_only", "start_end_at_join", "start_end_at_join_disabled_phi"):
            parts = re.split(r"(?m)^(?=define )", ir)
            notes = dict()
            for n, part in enumerate(parts):
                head = part.split("\n", 1)[0]
                for router in ROUTERS:
                    tag = "8dispatch%d%s17h" % (len(router), router)
                    if part.startswith("define") and tag in head:
                        parts[n], slot, join = patch(part, mode)
                        notes[router] = dict(slot=slot, join=join)
            require(sorted(notes) == sorted(ROUTERS), "routers found")
            pl = temp / (mode + ".ll")
            obj = temp / (mode + ".o")
            pl.write_text("".join(parts))
            subprocess.run([llc, "-O3", "-relocation-model=pic", "-function-sections", "-filetype=obj", pl, "-o", obj], check=True)
            o = verify.Object(obj.read_bytes())
            row = dict(mode=mode, ir_sha256=sha256(pl.read_bytes()).hexdigest(), markers=notes)
            for router in ROUTERS:
                start, _, size = verify.SWITCHES[router]
                target = node.blob[node.offset(start):node.offset(start) + size]
                row[router] = variants.compare(target, router_body(o, router), start)
            rows.append(row)
            d, t = row["direct"], row["timed"]
            fmt = "%s direct %d/%d shape-equal %d/%d hunks %d frame %s | timed %d/%d shape-equal %d/%d hunks %d"
            print(fmt % (mode, d["source_bytes"], d["target_bytes"], d["shape_equal_instructions"],
                         d["target_instructions"], len(d["hunks"]), d["source_frame"], t["source_bytes"],
                         t["target_bytes"], t["shape_equal_instructions"], t["target_instructions"], len(t["hunks"])))
        for row in raw_probes(temp, lib, llc, node):
            rows.append(row)
            d, t = row["direct"], row["timed"]
            print(fmt % (row["mode"], d["source_bytes"], d["target_bytes"], d["shape_equal_instructions"],
                         d["target_instructions"], len(d["hunks"]), d["source_frame"], t["source_bytes"],
                         t["target_bytes"], t["shape_equal_instructions"], t["target_instructions"], len(t["hunks"])))
    llc_version = subprocess.check_output([llc, "--version"], text=True).split("\n")[1].strip()
    out = dict(target_sha256=verify.SHA, flags=verify.FLAGS, source_sha256=sha256(text.encode()).hexdigest(),
               rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(), llc=llc_version,
               llc_flags=["-O3", "-relocation-model=pic", "-function-sections", "-filetype=obj"], probes=rows)
    (HERE / "lifetime.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
