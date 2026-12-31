"""Static comparison of the HyperEvm and EvmState JSON readers of node #115 (RE-011 #3918). MIT."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
STATE = runpy.run_path("research/work-items/RE-011-evm-state-rmp-3197450/census.py")
elf, old, frames, sha = (STATE[k] for k in ("elf", "old", "frames", "sha"))
decode, pick, compare, same, constant = (STATE[k] for k in ("decode", "pick", "compare", "same", "constant"))
WINDOW_PREFIX = "node115-evm-hyper-json-"
DEFAULTS = (0x64e2988, 0x64e2990)   # GOT slots of BuildBlockContext::small and ::big
# start: end, build, type, instructions, call counts of checked callees
CASES = {
    0x1e95b10: (0x1e99421, "first", "8HyperEvm", 2714, {0x1f8aeb0: 2, 0x22eb590: 2, 0x1ee3ee0: 4, 0x1db12d0: 14, 0x1db6060: 1}),
    0x1f8aeb0: (0x1f8bb97, "first", "8EvmState", 673, {0x2699f40: 2, 0x2d6b990: 2, 0x1d9dae0: 4}),
    0x4044ce0: (0x4048593, "second", "8HyperEvm", 2666, {0x40ea0d0: 2, 0x4212d60: 2, 0x40c7460: 4, 0x3f3e240: 14, 0x3f438f0: 1}),
    0x40ea0d0: (0x40ead8e, "second", "8EvmState", 716, {0x3f83a50: 2, 0x3c897d0: 3, 0x3f27850: 4}),
}


def reader(folder, start):
    return pick(folder, "10serde_json2de", "18deserialize_struct", CASES[start][2], "9___Visitor")


def inside(objects, obj, ref, add):
    """Offset of an operand within its merged fixed-size entry; the whole entry is then compared."""
    owner, (idx, pos, _) = old["resolve"](objects, obj, ref, add+4)
    sec = owner.sections[idx]
    return pos % sec["sh_entsize"] if sec["sh_flags"] & 0x30 == 0x10 else 0


def measure(t, folder, START):
    END, _, kind_name, COUNT, counts = CASES[START]
    assert t.fde[START] == END
    objects, obj, (sym, body, fields, sec, _) = reader(folder, START)
    raw = t.read(START, END-START)
    diff, mask = compare(body, raw, fields)
    ops = decode(raw, START)
    assert len(ops) == COUNT
    ends = {i.address+i.size-START: i for i in ops}
    calls = [i.operands[0].imm for i in ops if i.mnemonic == "call" and i.op_str.startswith("0x")]
    assert all(calls.count(a) == n for a, n in counts.items())
    rows, seen, done, constants, callees, slots = [], {}, set(), [], [], {}
    for x, kind, ref, add in fields:
        dst, i = frames["rel"](t, START+x), ends[x+4]
        name = old["symbol_key"](obj, ref)
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == dst
            assert dst in t.fde or dst == 0x63f0a50
        else:
            assert "rip" in i.op_str and i.address+i.size+i.disp == dst
        if seen.setdefault((name, add), dst) != dst:
            raise ValueError("one symbol, two targets: "+name)
        if dst not in done:
            done.add(dst)
            if kind == 4 and dst in t.fde:
                callees.append([dst, name, same(t, objects, obj, ref, dst)])
            elif kind == 9:
                assert t.rel.get(dst) in t.fde or ref.name == "memcpy"
                slots[dst] = [ref.name, t.rel.get(dst)]
            elif kind == 2 and dst not in t.fde:
                back = inside(objects, obj, ref, add)
                constants.append(constant(t, objects, obj, sec, ref, add-back, dst-back, (START,)))
        rows.append(dict(offset=x, width=4, kind=kind, addend=add, target=dst, object_symbol=name))
    if kind_name == "8HyperEvm":
        assert all(part in slots[a][0] for a, part in zip(DEFAULTS, ("BuildBlockContext5small", "BuildBlockContext3big")))
        state, = [c for c in callees if "8EvmState" in c[1] and "18deserialize_struct" in c[1]]
        assert counts[state[0]] == 2 and state[2] == [CASES[state[0]][0]-state[0]]*2+[0]
    for bad in [body[:-1], bytes([body[0]^1])+body[1:], t.read(START+1, len(raw))]:
        assert not frames["matches"](bad, raw, rows)
    for r in rows:
        assert not frames["matches"](body, raw, [u for u in rows if u != r])
    frame = frames["unwind"](t, START, obj, sec)
    print(f"{START:#x} bytes {len(body)} raw {len(body)-len(diff)} fields {len(rows)} outside {len(body)-len(mask)}",
          f"residual 0 labels {sum(c.get('table', 0) for c in constants)} CFI {len(frame['cfi'])//2}",
          f"LSDA {len(frame['table'])//2}")
    print("  callees", len(callees), "same outside fields", sum(1 for c in callees if c[2] and c[2][2] == 0))
    for c in callees:
        if not c[2] or c[2][2] != 0:
            print("    other", hex(c[0]), c[2], c[1][-70:])
    return body, dict(start=START, end=END, symbol=sym, target_sha=sha(raw),
                      source_body_sha256=sha(body), raw_unequal=diff, relocations=rows, constants=constants,
                      callees=callees, slots={hex(k): v for k, v in slots.items()}, unwind=frame)


def controls(t, out):
    cases = [(0x1e95b10, "first-plain"), (0x1e95b10, "second"), (0x1f8aeb0, "second"), (0x4044ce0, "second-plain"), (0x4044ce0, "first"),
             (0x4044ce0, "nokeep"), (0x4044ce0, "renamed"), (0x40ea0d0, "second-plain"), (0x40ea0d0, "first"), (0x40ea0d0, "nokeep")]
    for start, name in cases:
        _, _, fn = reader(out/name, start)
        try:
            measure(t, out/name, start)
        except (AssertionError, ValueError) as exc:
            print("reject", hex(start), name, len(fn[1]), type(exc).__name__, str(exc)[:60])
        else:
            raise SystemExit("accepted control "+name)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix+"/bodies.bin", prefix+"/census.json"
    windows = [dict(id=WINDOW_PREFIX+f"{r['start']:x}", component="evm", target="node115",
                    label=f"{CASES[r['start']][2][1:]} JSON reader ({r['start']:#x})", start=r["start"], end=r["end"],
                    target_body_sha256=r["target_sha"], evidence=ev,
                    source=dict(path=src, encoding="binary", offset=r["source_offset"], length=r["end"]-r["start"],
                                body_sha256=r["source_body_sha256"]),
                    source_kind="Rust 1.95.0 ThinLTO reconstruction",
                    boundary_basis="Complete node115 FDE, decoded callees, CFI, LSDA and equal-length STT_FUNC",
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
    for start, case in CASES.items():
        body, record = measure(target, args.out/case[1], start)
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
