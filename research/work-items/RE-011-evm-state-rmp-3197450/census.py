"""Static comparison of the EvmState MessagePack readers of node #115 (RE-011 #3918). MIT."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
base = runpy.run_path("research/work-items/RE-011-evm-hyper-drop-3030f20/census.py")
elf, old, frames, sha = (base[k] for k in ("elf", "old", "frames", "sha"))
WINDOW_PREFIX = "node115-evm-state-rmp-"
# start: end, build, instructions, HyperEvm reader, its two call sites, missing-field helper
CASES = {
    0x1a1d3e0: (0x1a1e8a9, "plain", 1180, 0x18d0d90, [0x18d0ff1, 0x18d1542], 0x269a140),
    0x4aeb2f0: (0x4aec7b9, "plain", 1180, 0x4bf7ee0, [0x4bf8141, 0x4bf8692], 0x4e342b0),
    0x3197450: (0x3198989, "near", 1204, 0x33b8530, [0x33b878d, 0x33b8f69], 0x3f0f2e0),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def decode(body, start):
    ops = list(MD.disasm(body, start))
    assert ops and sum(i.size for i in ops) == len(body)
    return ops


def compare(body, raw, fields):
    """Raw differences and the relocation mask. Every unmasked byte must agree."""
    assert len(body) == len(raw)
    mask = set()
    for x, kind, _, add in fields:
        assert kind in (2, 4, 9) and (add == -4 or kind == 2) and body[x:x+4] == bytes(4)
        assert not mask & set(range(x, x+4))
        mask.update(range(x, x+4))
    diff = [i for i, (u, v) in enumerate(zip(body, raw)) if u != v]
    if set(diff)-mask:
        raise ValueError("unmasked differences: %d" % len(set(diff)-mask))
    return diff, mask


def pick(folder, *parts):
    objects = [elf.Obj(p) for p in sorted(folder.glob("*.rcgu.o.rcgu.o")) if p.stat().st_size]
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if all(x in f[0] for x in parts)]
    assert fn[4] == 0 and obj.bytes(fn[3]) == fn[1]
    return objects, obj, fn


def reader(folder):
    return pick(folder, "9any_inner", "8EvmState", "9___Visitor", "13ReadRefReader")


def same(t, objects, obj, ref, dst):
    """Compare a direct callee's full body outside its own relocations. No credit is taken from this."""
    try:
        owner, (sec, pos, _) = old["resolve"](objects, obj, ref)
    except (KeyError, ValueError, AssertionError):
        return None
    hits = [f for f in owner.funcs if f[3:] == (sec, pos)]
    if not hits or dst not in t.fde:
        return None
    body, fields = hits[0][1:3]
    raw = t.read(dst, t.fde[dst]-dst)
    mask = {x+n for x, *_ in fields for n in range(4)}
    if len(body) != len(raw):
        return [len(body), len(raw), None]
    return [len(body), len(raw), sum(1 for i, (u, v) in enumerate(zip(body, raw)) if u != v and i not in mask)]


def constant(t, objects, obj, sec, ref, add, dst, size):
    """Check the object bytes behind one PC-relative data operand, including jump tables and pointers."""
    owner, (idx, pos, _) = old["resolve"](objects, obj, ref, add+4)
    data, rel = owner.bytes(idx), owner.relocs[idx]
    if rel and all(r[0] == 2 for r in rel.values()):       # label-relative jump tables of this function
        assert owner is obj and not any(data)
        end = min([q for q in tables(obj, sec, idx) if q > pos] + [len(data)])
        for q in range(pos, end, 4):
            k, label, z = rel[q]
            assert label["st_shndx"] == sec
            want = label["st_value"]+z-(q-pos)
            disp, = struct.unpack("<i", t.read(dst+q-pos, 4))
            assert dst+disp == size[0]+want
        return dict(address=dst, table=(end-pos)//4)
    flags = owner.sections[idx]["sh_flags"]
    if rel:
        n = len(data)-pos
    elif flags & 0x20:                                     # SHF_STRINGS: one terminated entry
        n = data.index(b"\0", pos)+1-pos
    else:
        n = owner.sections[idx]["sh_entsize"] if flags & 0x10 else len(data)-pos
    value, found = data[pos:pos+n], t.read(dst, n)
    row = dict(address=dst, bytes=found.hex())
    for q, (k, sub, z) in sorted(rel.items()):
        if not pos <= q < pos+n:
            continue
        assert k == 1 and value[q-pos:q-pos+8] == bytes(8)
        value, found = (b[:q-pos]+bytes(8)+b[q-pos+8:] for b in (value, found))
        to = t.rel[dst+q-pos]
        row.setdefault("pointers", []).append([q-pos, to])
        if to in t.fde:
            continue
        other, (i, p, _) = old["resolve"](objects, owner, sub, z)
        length = int.from_bytes(data[pos+8:pos+16], "little") if q == pos else 16
        text = other.bytes(i)[p:p+length]
        assert text == t.read(to, len(text)), (hex(dst), text)
        row.setdefault("text", []).append(text.decode("latin1"))
    assert value == found, (hex(dst), value, found)
    return row


def tables(obj, sec, idx):
    """Start offsets of all tables of section idx that function section sec refers to."""
    return sorted({ref["st_value"]+add+4 for _, (k, ref, add) in obj.relocs[sec].items() if ref["st_shndx"] == idx})


def measure(t, folder, a):
    end, build, count, caller, calls, missing = CASES[a]
    assert t.fde[a] == end
    ins = decode(t.read(caller, t.fde[caller]-caller), caller)
    assert [i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(a)] == calls
    objects, obj, (sym, body, fields, sec, _) = reader(folder/build)
    raw = t.read(a, end-a)
    diff, mask = compare(body, raw, fields)
    ops = decode(raw, a)
    assert len(ops) == count
    ends = {i.address+i.size-a: i for i in ops}
    rows, seen, constants, callees = [], {}, [], []
    for x, kind, ref, add in fields:
        dst, i = frames["rel"](t, a+x), ends[x+4]
        name = old["symbol_key"](obj, ref)
        assert kind in (2, 4, 9)
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == dst
            assert dst in t.fde or dst == 0x63f0a50
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == dst
        if seen.setdefault((name, add), dst) != dst:
            raise ValueError("one symbol, two targets: "+name)
        if dst not in [r["target"] for r in rows]:
            if kind == 4 and dst in t.fde:
                callees.append([dst, name, same(t, objects, obj, ref, dst)])
            elif kind == 9:
                assert t.rel.get(dst, dst) in t.fde or ref.name == "memcpy"
            elif kind == 2 and dst not in t.fde:
                constants.append(constant(t, objects, obj, sec, ref, add, dst, (a,)))
        rows.append(dict(offset=x, width=4, kind=kind, addend=add, target=dst, object_symbol=name))
    helper, = [c for c in callees if "MissingFieldDeserializer" in c[1] and "EvmDb" in c[1]]
    assert helper[0] == missing and helper[2] == [104, 104, 0]
    for bad in [body[:-1], bytes([body[0]^1])+body[1:], t.read(a+1, len(raw))]:
        assert not frames["matches"](bad, raw, rows)
    for r in rows:
        assert not frames["matches"](body, raw, [u for u in rows if u != r])
    frame = frames["unwind"](t, a, obj, sec)
    labels = sum(c.get("table", 0) for c in constants)
    print(f"{a:#x} {build} bytes {len(body)} raw {len(body)-len(diff)} fields {len(rows)}",
          f"outside {len(body)-len(mask)} residual 0 labels {labels} CFI {len(frame['cfi'])//2}",
          f"LSDA {len(frame['table'])//2 if frame.get('table') else 0}")
    print("  callees", len(callees), "same outside fields", sum(1 for c in callees if c[2] and c[2][2] == 0),
          "other", [[hex(c[0]), c[2]] for c in callees if not c[2] or c[2][2] != 0])
    return body, dict(start=a, end=end, build=build, caller=caller, calls=calls, symbol=sym,
                      target_sha=sha(raw), source_body_sha256=sha(body), raw_unequal=diff,
                      relocations=rows, constants=constants, callees=callees, unwind=frame)


def controls(t, folder):
    """The same source without drop glue, and with one renamed field, must be refused."""
    _, obj, fn = reader(folder/"nodrop")
    print("reject no Drop", len(fn[1]), "of", CASES[0x1a1d3e0][0]-0x1a1d3e0)
    assert len(fn[1]) == 5316
    CASES_COPY = dict(CASES)
    try:
        CASES[0x1a1d3e0] = (*CASES_COPY[0x1a1d3e0][:1], "renamed", *CASES_COPY[0x1a1d3e0][2:])
        measure(t, folder, 0x1a1d3e0)
    except (AssertionError, ValueError) as exc:
        print("reject renamed field", type(exc).__name__, str(exc)[:60])
    else:
        raise SystemExit("accepted a renamed field")
    finally:
        CASES.update(CASES_COPY)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix+"/bodies.bin", prefix+"/census.json"
    windows = [dict(id=WINDOW_PREFIX+f"{r['start']:x}", component="evm", target="node115",
                    label=f"EvmState MessagePack reader ({r['start']:#x})", start=r["start"], end=r["end"],
                    target_body_sha256=r["target_sha"], evidence=ev,
                    source=dict(path=src, encoding="binary", offset=r["source_offset"], length=r["end"]-r["start"],
                                body_sha256=r["source_body_sha256"]),
                    source_kind="Rust 1.95.0 ThinLTO reconstruction",
                    boundary_basis="Complete node115 FDE, decoded callers, CFI, LSDA and equal-length STT_FUNC",
                    relocations=dict(path=ev, pointer=["records", i, "relocations"]))
               for i, r in enumerate(records)]
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = elf.Target()
    print("node115", elf.SHA)
    blob, records = b"", []
    for start in CASES:
        body, record = measure(target, args.out, start)
        at = blob.find(body)
        if at < 0:
            at, blob = len(blob), blob+body
        records.append(dict(record, source_offset=at))
    controls(target, args.out)
    text = (json.dumps(dict(target_sha256=elf.SHA, records=records), indent=1, sort_keys=True)+"\n").encode()
    for name, value in [("bodies.bin", blob), ("census.json", text)]:
        if args.write:
            (HERE/name).write_bytes(value)
        assert (HERE/name).read_bytes() == value, name
        print(name, sha(value))
