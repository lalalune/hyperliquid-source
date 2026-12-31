"""Full FDE replay for the margin-tier range selector, with operand checks."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

PREV = Path("research/work-items/RE-007-risk-tier-bounds")
sys.path.insert(0, str(PREV))
import replay as previous
from replay import ROOT, DEST, abi, elf, need, read_build, uw

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())


def place(code, fields, dests):
    data = bytearray(code)
    for row, dest in zip(fields, dests, strict=True):
        i = row["offset"]
        need(row["width"] == 4 and row["addend"] == -4 and data[i:i+4] == bytes(4), "RELA")
        struct.pack_into("<i", data, i, dest + row["addend"] - ROOT - i)
    return data


def controls(code, fields, target):
    # Exercise both comparisons, including flips a text-only mask would miss.
    covered = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    linked = place(code, fields, DEST)
    need(linked == target and len(covered) == 28, "placement")
    for i in range(len(code)):
        bad = bytearray(target)
        bad[i] ^= 1
        cmp = abi.compare(code, bad, fields)
        need(cmp["relocation_qualified"] == (i in covered) and linked != bad, "mutation")
    for j in range(len(fields)):
        masked = fields[:j] + fields[j+1:]
        need(not abi.compare(code, target, masked)["relocation_qualified"], "missing field")
    wrong = list(DEST)
    wrong[1], wrong[2] = wrong[2], wrong[1]
    need(place(code, fields, wrong) != target, "wrong partition")
    print("450 bit flips: 422 outside fields, 28 inside, all rejected after placement")
    print("7 omissions rejected, through/below exchange rejected")


def main(write):
    t, node = elf.Target(), uw.load_target()
    need(t.fde_extent(ROOT) == 450, "selector FDE")
    target = t.read(ROOT, 450)
    print("RE-007 #3916 risk", elf.TARGET_SHA256, hex(ROOT), "capstone", capstone.__version__)
    print("target", target.hex())
    sites = previous.callers(node)
    # Reuse the earlier packet's two independent ELF readers on this source.
    previous.P = P
    name, funcs, frame, cmd = previous.compile_mode("hinted")
    body, fields = funcs[name]
    print("source", body.hex())
    result = abi.compare(body, target, fields)
    need(result["raw_equal_bytes"] == 426 and result["relocation_qualified"], "full text")
    need(abi.certificate(body,100,268) == abi.certificate(target,100,268), "guard")
    fde = previous.unwind_check(frame, node.frame(ROOT), 0)
    helpers = previous.bindings(funcs, fields, t, target, 0)
    rela = t.secs[".rela.dyn"]
    slots = {o: v for o,k,v in struct.iter_unpack("<QQq", elf.rodata(t,rela["addr"],rela["size"])) if k==8}
    loc = DEST[5]
    need(slots[loc] == 0x44d3f6 and slots[DEST[6]] == 0x16817e0, "dynamic addends")
    locbytes = elf.rodata(t,loc,24)
    need(bytes.fromhex(fields[5]["location_hex"])[8:] == locbytes[8:] == struct.pack("<QII",79,1020,51),
         "source and target Location")
    path = elf.rodata(t,slots[loc],79).decode()
    need(path.endswith("library/core/src/slice/index.rs") and t.fde_extent(slots[DEST[6]]) == 200, "panic")
    print("Location", hex(loc), hex(slots[loc]), path, locbytes.hex())
    print("panic slot", hex(DEST[6]), "RELATIVE", hex(slots[DEST[6]]), "200 bytes")
    controls(body, fields, target)
    resolved = elf.resolve(fields, target, ROOT)
    for row in resolved:
        print("field", row["offset"], row["kind"], row["symbol"], row["resolved"])
    print("raw 426/450, outside 422/422, observed placement 450/450")
    # Negative build: retain a checked assertion at the merge.
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        checked = ["checked" if a=="hinted" else a for a in cmd]
        subprocess.run(checked+["--out-dir", tmp], check=True)
        other, rel, _ = read_build(Path(tmp), "range")[name]
        need(len(other) == 492, "checked control extent")
        print("checked assertion",len(other),elf.sha(other),other.hex())
    record = dict(source_offset=0, start=ROOT, end=ROOT+len(target), symbol=name, command=cmd,
                  source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(target),
                  relocations=resolved, unwind=fde, helpers=helpers, **result)
    data = dict(target_sha256=elf.TARGET_SHA256, source_sha256=elf.sha((P/"range.rs").read_bytes()),
                callers=sites, records=[record], checked_control=dict(command=checked, length=len(other),
                sha256=elf.sha(other), fields=rel))
    for filename, blob in [("records.json",(json.dumps(data,indent=2, sort_keys=True)+"\n").encode()),("bodies.bin",body)]:
        if write:
            (P/filename).write_bytes(blob)
        need((P/filename).read_bytes()==blob, filename)
        print(filename, elf.sha(blob))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
