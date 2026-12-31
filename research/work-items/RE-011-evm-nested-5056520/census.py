"""RE-011 #3918. Static nested precompile sequence comparison. MIT."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
prior = ROOT / "research/work-items/RE-011-evm-outcome-5af5b00"
wire = runpy.run_path(str(prior / "census.py"))["wire"]
elf, old, sha, rel = (wire[k] for k in ("elf", "old", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-nested-json-"
SEQ = 0x5056520
PARENT = 0x5084b90
INNER = 0x5056020


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    r, = records
    w = dict(id=WINDOW_PREFIX + f"{SEQ:x}", component="evm", target="node115",
             label="serde collect_seq for address and precompile pairs JSON (0x5056520)",
             start=SEQ, end=r["end"], target_body_sha256=r["target_sha"],
             source=dict(path=src, encoding="binary", offset=0,
                         length=r["end"]-SEQ, body_sha256=r["source_body_sha256"]),
             source_kind="serde dependency rebuild", dependency="vendored-crates", evidence=ev,
             boundary_basis="Complete #115 FDE, CFI, two inner collect_seq edges and equal STT_FUNC",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


def load(folder):
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]
    found = {}
    for a, tag in [(SEQ, "11collect_seq"), (PARENT, "15serialize_entry")]:
        found[a], = [(o, f) for o in objects for f in o.funcs if tag in f[0]
                     and "4H160" in f[0] and "ReadPrecompileResult" in f[0]]
    return objects, found


def check(t, md, objects, load_result, a):
    obj, (name, code, fields, sec, pos) = load_result[a]
    end = {SEQ: 0x5056bda, PARENT: 0x5084dc9}[a]
    assert t.starts.count(a) == 1 and t.fde[a] == end and end-a == len(code)
    assert pos == 0 and obj.bytes(sec) == code
    raw = t.read(a, len(code))
    changes, mask = wire["shared"]["compare"](code, raw, fields)
    frame = wire["shared"]["frames"]["unwind"](t, a, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == len(raw)
    ends = {i.address+i.size-a: i for i in ins}
    helpers, rels, refs = {}, [], {}
    for x, k, sub, add in fields:
        d = rel(t, a+x)
        token = old["symbol_key"](obj, sub)
        assert refs.setdefault(token, d) == d
        i = ends[x+4]
        assert add == -4
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            if a == SEQ and d not in helpers:
                assert t.starts.count(d) == 1
                helpers[d] = wire["auxiliary"](t, objects, obj, sub, d)
            if d in (INNER, SEQ):
                assert "11collect_seq" in token
                q, (idx, off, _) = old["resolve"](objects, obj, sub)
                assert off == 0
                expected = ((prior / "bodies.bin").read_bytes()[982:] if d == INNER
                            else load_result[SEQ][1][1])
                assert q.bytes(idx) == expected
        else:
            assert a == PARENT and k in (2, 9) and i.disp_size == 4
            assert "rip" in i.op_str and i.address+i.size+i.disp == d
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    if a == SEQ:
        assert Counter(r["target"] for r in rels) == {INNER: 2, 0x5963a10: 10, 0x51356d0: 3, 0x4e2f320: 2}
        assert [a+r["offset"]-1 for r in rels if r["target"] == INNER] == [0x505683a, 0x50568ad]
        assert helpers[INNER]["source_size"] == helpers[INNER]["target_size"] == 1276
        _, inner = json.loads((prior / "census.json").read_bytes())["records"]
        assert inner["source_body_sha256"] == helpers[INNER]["source_sha"]
        assert [(f["offset"], f["target"]) for f in helpers[INNER]["fields"]] == [
            (f["offset"], f["target"]) for f in inner["relocations"]]
    else:
        assert [a+r["offset"]-1 for r in rels if r["target"] == SEQ] == [0x5084cf4]
    wire["base"]["controls"](code, raw, rels, mask, t.read(a+1, len(code)))
    print(f"{a:#x} raw={len(code)-len(changes)}/{len(code)} fields={len(fields)} outside={len(code)-len(mask)} unequal=0")
    for d, h in helpers.items():
        print(hex(d), "object", h["source_size"], "target", h["target_size"])
    return code, dict(start=a, end=end, source_offset=0, symbol=name,
                      target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(code),
                      raw_unequal=changes, relocations=rels, helpers=list(helpers.values()), unwind=frame)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("suffix")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    wire["CALLS"].update({INNER: "11collect_seq", 0x51356d0: "Iterator4next", 0x4e2f320: "4H160"})
    objects, load_result = load(args.folder / ("nest-"+args.suffix))
    body, row = check(t, md, objects, load_result, SEQ)
    _, caller = check(t, md, objects, load_result, PARENT)
    _, direct = load(args.folder / "direct")
    wrong = direct[SEQ][1][1]
    assert len(wrong) == 1757
    print("reject direct iterator", len(wrong), "expected", len(body))
    doc = dict(target_sha256=elf.SHA, records=[row], caller_control=caller, direct_sha=sha(wrong))
    report = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    report = re.sub(rb"\.llvm\.[0-9]+(?=\x22)", b"", report)
    for file, content in [("bodies.bin", body), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
