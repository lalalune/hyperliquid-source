"""RE-011 #3918. Static comparison of the compact JSON precompile result. MIT."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
wire = runpy.run_path("research/work-items/RE-011-evm-wire-json-5b61290/census.py")
elf, old, outer, sha, rel = (wire[k] for k in ("elf", "old", "outer", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-outcome-json-"
TX = 0x5af5b00
TAGS = ["Ok", "OutOfGas", "Error", "UnexpectedError"]
LITERALS = {0x93e72e: b"Ok", 0x4591f8: b"OutOfGas", 0x93e730: b"Error",
            0x93e735: b"UnexpectedError", 0x459738: b"gas_used", 0x93e6fe: b"bytes",
            0x93e331: b"internal error: entered unreachable code"}
outer["DATA"].update(LITERALS)
wire["CALLS"][0x5077210] = "15serialize_entryey"


def load(folder):
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]
    selected, = [(o, f) for o in objects for f in o.funcs if "20ReadPrecompileResult" in f[0]
                 and "9serializeQ" in f[0] and "serde_json" in f[0] and "10JsonBuffer" in f[0]]
    return objects, selected


def jump_table(t, objects, obj, symbol, section, boundaries, raw):
    owner, (idx, pos, _) = old["resolve"](objects, obj, symbol)
    assert pos == 0 and owner.bytes(idx) == bytes(16)
    entries = []
    for n, delta in enumerate(struct.unpack("<4i", raw)):
        k, dest, add = owner.relocs[idx][4*n]
        q, (sec, off, _) = old["resolve"](objects, owner, dest, add-4*n)
        assert k == 2 and q is obj and section == sec
        assert TX+off in boundaries and TX+off == 0x93d270+delta
        entries.append(dict(tag=TAGS[n], addend=add, target=TX+off))
    return dict(address=0x93d270, raw=raw.hex(), entries=entries)


def location(t, objects, obj, symbol, d):
    owner, (idx, off, _) = old["resolve"](objects, obj, symbol)
    data = owner.bytes(idx)[off:off+24]
    assert data == t.read(d, 24) == struct.pack("<QQII", 0, 59, {0x64bcc80: 747, 0x64bcc98: 768}[d], 42)
    k, sub, add = owner.relocs[idx][off]
    assert k == 1
    q, (sec, pos, _) = old["resolve"](objects, owner, sub, add)
    assert q.bytes(sec)[pos:pos+59] == t.read(t.rel[d], 59) == outer["PATH"]
    return dict(address=d, raw=data.hex(), path=outer["PATH"].decode(), addend=add, path_va=t.rel[d])


def inspect(t, md, folder, controls):
    objects, (obj, (symbol, code, fields, sec, pos)) = load(folder)
    assert t.starts.count(TX) == 1 and t.fde[TX] == TX+982
    assert pos == 0 and obj.bytes(sec) == code and len(code) == 982
    raw = t.read(TX, len(code))
    changes, mask = wire["shared"]["compare"](code, raw, fields)
    frame = wire["shared"]["frames"]["unwind"](t, TX, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, TX))
    assert sum(i.size for i in ins) == len(raw)
    ends = {i.address+i.size-TX: i for i in ins}
    data, helpers, rels, refs = {}, {}, [], {}
    for x, k, sub, add in fields:
        d = rel(t, TX+x)
        token = old["symbol_key"](obj, sub)
        assert refs.setdefault(token, d) == d
        i = ends[x+4]
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            if d not in helpers:
                assert t.starts.count(d) == 1
                helpers[d] = wire["auxiliary"](t, objects, obj, sub, d)
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            if k == 9:
                assert i.mnemonic == "call" and d == 0x64df730 and "5panic" in token
                assert t.rel[d] == 0x1680e60 and t.starts.count(t.rel[d]) == 1
            elif d == 0x93d270:
                assert k == 2 and i.mnemonic == "lea"
                args = (t, objects, obj, sub, sec, {j.address for j in ins})
                table = t.read(d, 16)
                data[d] = jump_table(*args, table)
                if controls:
                    try:
                        jump_table(*args, table[4:8]+table[:4]+table[8:])
                    except AssertionError:
                        print("reject swapped Ok and OutOfGas branches")
                    else:
                        raise ValueError("wrong table accepted")
            else:
                assert k == 2 and i.mnemonic == "lea"
                fn = outer["constant"] if d in LITERALS else location
                data[d] = fn(t, objects, obj, sub, d)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    assert data.keys() == LITERALS.keys() | {0x93d270, 0x64bcc80, 0x64bcc98}
    assert helpers.keys() == {0x50a3510, 0x5077210, 0x507a4c0, 0x5963a10}
    wire["base"]["controls"](code, raw, rels, mask, t.read(TX+1, len(code)))
    print(f"{TX:#x} raw={982-len(changes)}/982 fields={len(fields)} outside={982-len(mask)} unequal=0")
    for d, h in helpers.items():
        print(hex(d), "object", h["source_size"], "target", h["target_size"])
    return code, dict(start=TX, end=TX+982, source_offset=0, symbol=symbol, name="ReadPrecompileResult",
                      target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(code),
                      raw_unequal=changes, relocations=rels, helpers=list(helpers.values()),
                      data=list(data.values()), got={"0x64df730": t.rel[0x64df730]}, unwind=frame)


SEQ = 0x5056020


def sequence(t, md, folder):
    def pick(path):
        objects = [elf.Obj(p) for p in sorted(path.glob("evm_ser.*.rcgu.o"))]
        selected, = [(o, f) for o in objects for f in o.funcs if "11collect_seq" in f[0]
                     and "ReadPrecompileInput" in f[0] and "ReadPrecompileResult" in f[0]]
        return objects, selected

    objects, (obj, (symbol, code, fields, sec, pos)) = pick(folder)
    assert t.starts.count(SEQ) == 1 and t.fde[SEQ] == SEQ+1276
    assert pos == 0 and obj.bytes(sec) == code and len(code) == 1276
    raw = t.read(SEQ, len(code))
    changes, mask = wire["shared"]["compare"](code, raw, fields)
    frame = wire["shared"]["frames"]["unwind"](t, SEQ, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, SEQ))
    assert sum(i.size for i in ins) == len(raw)
    ends = {i.address+i.size-SEQ: i for i in ins}
    wire["CALLS"].update({0x5140430: "Iterator4next", 0x5af51a0: "19ReadPrecompileInput",
                          TX: "20ReadPrecompileResult"})
    helpers, rels, refs = {}, [], {}
    for x, k, sub, add in fields:
        d = rel(t, SEQ+x)
        token = old["symbol_key"](obj, sub)
        assert refs.setdefault(token, d) == d
        i = ends[x+4]
        assert k == 4 and i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        if d not in helpers:
            assert t.starts.count(d) == 1
            helpers[d] = wire["auxiliary"](t, objects, obj, sub, d)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == 4 and helpers.keys() == {0x5140430, 0x5af51a0, TX, 0x5963a10}
    wire["base"]["controls"](code, raw, rels, mask, t.read(SEQ+1, len(code)))
    _, (_, (_, bad, badfields, _, _)) = pick(folder.parent/"new-wide")
    assert len(bad) == len(code) and [(x,k,z) for x,k,_,z in fields] == [(x,k,z) for x,k,_,z in badfields]
    delta = [i for i, (a,b) in enumerate(zip(bad, raw)) if i not in mask and a != b]
    assert len(delta) == 18 and delta[0] == 85
    print("reject widened input gas", delta)
    print(f"{SEQ:#x} raw={1276-len(changes)}/1276 fields={len(fields)} outside={1276-len(mask)} unequal=0")
    for d, h in helpers.items():
        print(hex(d), "object", h["source_size"], "target", h["target_size"])
    return code, dict(start=SEQ, end=SEQ+1276, source_offset=982, symbol=symbol, name="serde collect_seq for precompile pairs",
                      target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(code),
                      raw_unequal=changes, relocations=rels, helpers=list(helpers.values()), unwind=frame,
                      wide_sha=sha(bad), wide_unmasked_differences=delta)


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        w = dict(id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
                 label=f"{r['name']} JSON ({a:#x})",
                 start=a, end=r["end"], target_body_sha256=r["target_sha"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"],
                             length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO wire reconstruction", evidence=ev,
                 boundary_basis="Complete #115 FDE, CFI, precompile result edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if a == SEQ:
            w.update(dependency="vendored-crates", source_kind="serde dependency rebuild")
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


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
    caller = 0x5056020
    assert t.fde[caller] == 0x505651c
    edges = [dict(parent=caller, site=i.address, raw=i.bytes.hex(), target=TX)
             for i in md.disasm(t.read(caller, t.fde[caller]-caller), caller)
             if i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == TX]
    assert [e["site"] for e in edges] == [0x50561f8, 0x5056317]
    body, row = inspect(t, md, args.folder / ("out-"+args.suffix), True)
    wrong = args.folder / "negative"
    assert load(wrong)[1][1][1] == body
    try:
        inspect(t, md, wrong, False)
    except ValueError as exc:
        assert str(exc).endswith("b'UnexpectedErroX'")
        print("reject unchanged text", exc)
    else:
        raise AssertionError("accepted renamed variant")
    seq, loop = sequence(t, md, args.folder / ("new-"+args.suffix))
    parent = 0x5056520
    assert t.fde[parent] == 0x5056bda
    calls = [dict(parent=parent, site=i.address, raw=i.bytes.hex(), target=SEQ)
             for i in md.disasm(t.read(parent, t.fde[parent]-parent), parent)
             if i.mnemonic in ("call", "jmp") and i.imm_size == 4 and i.operands[0].imm == SEQ]
    assert [e["site"] for e in calls] == [0x505683a, 0x50568ad]
    edges.extend(calls)
    body += seq
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=[row, loop]), indent=2, sort_keys=True)+"\n").encode()
    report = re.sub(rb"\.llvm\.[0-9]+(?=\x22)", b"", report)
    for file, content in [("bodies.bin", body), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
