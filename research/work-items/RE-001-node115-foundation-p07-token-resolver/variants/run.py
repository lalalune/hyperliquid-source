"""Negative-control sweep for 0x46dbba0. Each entry of variants.json edits the harness, build.sh rebuilds it, and the
resolve_token body is compared instruction by instruction (branch and call operands ignored) with #115 0x46dbba0..0x46dc0ac;
the harness is restored at the end. v0 is the committed shape. Run from the repository root:
python3 research/work-items/RE-001-node115-foundation-p07-token-resolver/variants/run.py"""
import json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent; PK = HERE.parent; HV = PK / "harness"
def norm(txt):
    out = []
    for l in txt.splitlines():
        m = re.match(r"^\s+[0-9a-f]+:\s+(.*)$", l)
        if not m: continue
        i = re.sub(r"<[^>]*>", "", m.group(1)); i = i.split("" + chr(35))[0].strip()
        if re.match(r"^(call|j[a-z]+)\s", i): i = i.split()[0]
        i = re.sub(r"rip ?[+-] ?0x[0-9a-f]+", "rip", i)
        out.append(i)
    return out
def main():
    W = Path(tempfile.mkdtemp())
    tgt = norm(subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "--start-address=0x46dbba0", "--stop-address=0x46dc0ac", "artifacts/node/115/hl-node"], capture_output=True, text=True).stdout)
    V = json.load(open(HERE / "variants.json"))
    keep = {p: (HV / p).read_text() for p in {e["file"] for v in V.values() for e in v["edits"]}}
    try:
        for name, v in V.items():
            for p, t in keep.items(): (HV / p).write_text(t)
            for e in v["edits"]:
                t = (HV / e["file"]).read_text(); assert t.count(e["old"]) == 1, (name, e["old"]); (HV / e["file"]).write_text(t.replace(e["old"], e["new"]))
            r = subprocess.run(["bash", str(PK / "build.sh"), str(W / "b")], capture_output=True, text=True)
            if r.returncode: print(name, "BUILDFAIL"); continue
            body = []
            for o in sorted((W / "b" / "objs").glob("*.o")):
                sym = [l.split()[-1] for l in subprocess.run(["nm", "--defined-only", str(o)], capture_output=True, text=True).stdout.splitlines() if "impl_ledger13resolve_token" in l]
                if sym: body = norm(subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "--disassemble=" + sym[0], str(o)], capture_output=True, text=True).stdout); break
            import difflib
            d = sum(1 for l in difflib.unified_diff(tgt, body, n=0, lineterm="") if l[:1] in "+-" and l[:3] not in ("+++", "---"))
            frame = next((i for i in body if i.startswith("sub    rsp") or i.startswith("sub rsp")), "?")
            print(name, "lines", len(body), "target", len(tgt), "diff", d, frame, "|", v["what"], flush=True)
    finally:
        for p, t in keep.items(): (HV / p).write_text(t)
        shutil.rmtree(W)
if __name__ == "__main__":
    main()
