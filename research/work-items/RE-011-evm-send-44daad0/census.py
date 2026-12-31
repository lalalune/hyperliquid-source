"""RE-011 #3918. Static comparison of the five-field pretty JSON writer. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
base = runpy.run_path("research/work-items/RE-011-evm-chain-json-44caa00/census.py")
elf, old, frames, sha = (base[k] for k in ("elf", "old", "frames", "sha"))
WINDOW_PREFIX = "node115-evm-send-json-"
SEND, END = 0x44daad0, 0x44dad77
KEY, RESERVE, CHAIN = base["KEY"], base["RESERVE"], base["CHAIN"]
FIELDS = {0x7d0668: b"destination_recipient", 0x7d067d: b"destination_chain_id",
          0x7d0691: b"gas_limit", 0x7d0578: b"nonce", 0x45a158: b"data"}
base["DATA"].update(FIELDS)
base["LOC"][0x648cff8] = ("serde_json/src/ser.rs", 2022, 9)
base["GOT"][0x64e0b08] = ("Error6syntax", 0x5c54800)
CALLS = {KEY: "13serialize_key", 0x3d3f8d0: "9Recipient", CHAIN: "5Chain", 0x4648c20: "gas",
         0x43cdf40: "9write_u64", 0x4656d90: "data", 0x44f4f10: "15SerializeStruct3end",
         RESERVE: "do_reserve_and_handle"}
EDGES = [0x7d0668, KEY, 0x3d3f8d0, 0x7d067d, KEY, CHAIN, 0x7d0691, 0x4648c20,
         0x7d0578, KEY, 0x43cdf40, 0x45a158, 0x4656d90, 0x44f4f10, 0x64e0b08,
         0x7db8e6, 0x6493ad0, 0x64df730, RESERVE, RESERVE, RESERVE, RESERVE, 0x648cff8, 0x64df520]


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + "/bodies.bin", prefix + "/census.json"
    r, = records
    assert (r["start"], r["end"]) == (SEND, END)
    row = dict(id=WINDOW_PREFIX + f"{SEND:x}", component="evm", target="node115",
               label="SendToEvmData pretty JSON writer (0x44daad0)", start=SEND, end=END,
               target_body_sha256=r["target_sha"], evidence=ev,
               source=dict(path=src, encoding="binary", offset=0, length=END-SEND,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO specialized in-memory writer",
               boundary_basis="Complete node115 FDE, CFI, decoded caller and equal STT_FUNC",
               relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={src: bodies_sha, ev: census_sha})


def load(folder):
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_send.evm_send*.rcgu.o"))]
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if "13SendToEvmDataNt" in f[0] and "9Serialize9serialize" in f[0]]
    return objects, obj, fn


base["LOC"][0x648c638] = ("itoa/src/lib.rs", 224, 1)
base["GOT"][0x64df498] = ("handle_error", 0x141e264)
base["LOC"][0x648cfe0] = ("serde_json/src/ser.rs", 2032, 9)
CONTROL = {
    CHAIN: base["EDGES"][CHAIN],
    0x43cdf40: [0x7d323d]*3 + [0x64df508, RESERVE, 0x648c638, 0x64df848, 0x648c638, 0x64df520],
    0x44f4f10: [0x64df508, RESERVE, RESERVE, RESERVE, 0x648cfe0, 0x64df848],
    RESERVE: [0x64df498, 0x43bd550, 0x64df498],
}


def helper(t, objects, obj, sym, d):
    assert t.starts.count(d) == 1
    unit, (name, code, rels, sec, pos) = old["fn_at"](objects, obj, sym)
    assert CALLS[d] in name
    target = t.read(d, t.fde[d]-d)
    row = dict(symbol=name, source_length=len(code), source_sha=sha(code),
               target_length=len(target), target_sha=sha(target))
    if d not in CONTROL:
        assert len(code) != len(target)
        return row
    assert not pos and unit.bytes(sec) == code
    diff, mask = base["support"]["compare"](code, target, rels)
    row.update(raw_unequal=diff, outside=len(code)-len(mask), fields=[],
               cfi=frames["unwind"](t, d, unit, sec))
    for (off, k, ref, add), dest in zip(rels, CONTROL[d], strict=True):
        key = old["symbol_key"](unit, ref)
        assert frames["rel"](t, d+off) == dest
        field = dict(offset=off, kind=k, addend=add, target=dest, symbol=key)
        if k == 2:
            field["data"] = base["data_ref"](t, objects, unit, ref, dest)
        elif k == 9:
            tag, to = base["GOT"][dest]
            assert tag in key
            if to is None:
                assert base["support"]["imported"](".rela.dyn", 6, dest, "memcpy")
            else:
                assert t.rel[dest] == to
            field["resolved"] = to
        else:
            assert k == 4 and dest in t.fde
            tag = {0x43bd550: "finish_grow"}.get(dest, CALLS.get(dest))
            assert tag in key
            _, child = old["fn_at"](objects, unit, ref)
            field.update(child_source_sha=sha(child[1]), source_length=len(child[1]),
                         target_length=t.fde[dest]-dest)
        row["fields"].append(field)
    return row


def caller(t, objects, body, name, calls):
    start = 0x4658b00
    assert t.starts.count(start) == 1 and t.fde[start] == 0x4658be4
    (obj, (sym, code, rels, sec, pos)), = [
        (o, f) for o in objects for f in o.funcs
        if "15serialize_entry" in f[0] and "6Option" in f[0] and "13SendToEvmData" in f[0]
    ]
    assert not pos and obj.bytes(sec) == code
    raw = t.read(start, t.fde[start]-start)
    diff, mask = base["support"]["compare"](code, raw, rels)
    frame = frames["unwind"](t, start, obj, sec)
    base["compare_cie"](t, obj, sec, frame)
    expected = [KEY, SEND, 0x7db8e6, 0x6493ad0, 0x64df730, RESERVE, RESERVE]
    fields = []
    for (off, k, ref, add), dest in zip(rels, expected, strict=True):
        key = old["symbol_key"](obj, ref)
        assert frames["rel"](t, start+off) == dest
        field = dict(offset=off, kind=k, addend=add, target=dest, symbol=key)
        if k == 4:
            assert raw[off-1] == 0xe8
            unit, child = old["fn_at"](objects, obj, ref)
            if dest == SEND:
                assert start+off-1 == 0x4658b4a and child[0] == name and child[1] == body
            else:
                assert child[0] == calls[dest]["symbol"] and sha(child[1]) == calls[dest]["source_sha"]
            field["child_source_sha"] = sha(child[1])
        elif k == 2:
            field["data"] = base["data_ref"](t, objects, obj, ref, dest)
        else:
            tag, to = base["GOT"][dest]
            assert k == 9 and tag in key and t.rel[dest] == to and to in t.fde
            field["resolved"] = to
        fields.append(field)
    assert raw[0x3e:0x44] == bytes.fromhex("49833e007416") and raw[0x74:0x78] == b"null"
    print(f"caller {start:#x} raw={len(code)-len(diff)}/{len(code)} outside={len(code)-len(mask)} direct child verified")
    return dict(start=start, end=t.fde[start], symbol=sym, source_sha=sha(code),
                source=code.hex(), target=raw.hex(), raw_unequal=diff, fields=fields, unwind=frame)


def measure(t, folder):
    objects, obj, (name, body, rels, sec, pos) = load(folder)
    assert not pos and obj.bytes(sec) == body and t.starts.count(SEND) == 1 and t.fde[SEND] == END
    raw = t.read(SEND, END-SEND)
    diff, mask = base["support"]["compare"](body, raw, rels)
    frame = frames["unwind"](t, SEND, obj, sec)
    assert frame["lsda"] is None
    base["compare_cie"](t, obj, sec, frame)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, SEND))
    assert sum(i.size for i in ins) == len(raw)
    ends = {i.address + i.size - SEND: i for i in ins}
    symbols, calls, data, fields = {}, {}, {}, []
    for (x, kind, s, add), d in zip(rels, EDGES, strict=True):
        i = ends[x+4]
        key = old["symbol_key"](obj, s)
        assert symbols.setdefault(key, d) == d and frames["rel"](t, SEND+x) == d
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            calls[d] = helper(t, objects, obj, s, d)
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            if kind == 9:
                tag, va = base["GOT"][d]
                assert i.mnemonic == "call" and tag in key and t.rel[d] == va and va in t.fde
                calls[d] = dict(symbol=tag, resolved=va)
            else:
                assert kind == 2 and i.mnemonic == "lea"
                data[d] = base["data_ref"](t, objects, obj, s, d)
        fields.append(dict(offset=x, width=4, kind=kind, addend=add, target=d, symbol=key))
    assert len(symbols) == len(set(EDGES))
    for dest in CONTROL:
        for f in calls[dest]["fields"]:
            if f["target"] in (KEY, RESERVE):
                assert f["child_source_sha"] == calls[f["target"]]["source_sha"]
    for i, offset in [(0x44dab3f, 32), (0x44daba5, 80), (0x44dabe4, 64), (0x44dac5e, 72)]:
        inst, = [x for x in ins if x.address == i]
        assert inst.operands[1].mem.disp == offset and "rbx" in inst.op_str
    assert [i.operands[1].imm for i in ins if i.op_str.startswith("edx, ")][:5] == list(map(len, FIELDS.values()))
    refs = {i.address: i for i in md.disasm(t.read(0x4658b00, t.fde[0x4658b00]-0x4658b00), 0x4658b00)}
    site = refs[0x4658b4a]
    assert site.bytes[0] == 0xe8 and site.operands[0].imm == SEND and t.fde[0x4658b00] == 0x4658be4
    row = dict(start=SEND, end=END, source_offset=0, symbol=name, source_body_sha256=sha(body),
               target_sha=sha(raw), raw_target=raw.hex(), raw_unequal=diff, relocations=fields,
               unwind=frame, calls=calls, data=data)
    print(f"{SEND:#x}..{END:#x} raw={len(body)-len(diff)}/{len(body)} outside={len(body)-len(mask)} fields={len(rels)}")
    for d in CALLS:
        v = calls[d]
        print(hex(d), v["source_length"], v["target_length"], v.get("outside", "extent mismatch"))
    return body, dict(target_sha256=elf.SHA, caller=caller(t, objects, body, name, calls), records=[row])


def controls(t, folder, body, row):
    raw, rels = bytes.fromhex(row["raw_target"]), row["relocations"]
    for wrong in (body[:-1], body+b"\0", t.read(SEND+1, len(body))):
        assert not frames["matches"](wrong, raw, rels)
    for r in rels:
        assert not frames["matches"](body, raw, [q for q in rels if q != r])
    for i in range(len(raw)):
        x = bytearray(raw)
        x[i] ^= 1
        if frames["matches"](body, x, rels):
            field, = [r for r in rels if r["offset"] <= i < r["offset"]+4]
            j = field["offset"]
            assert SEND+j+4+int.from_bytes(x[j:j+4], "little", signed=True) != field["target"]
    objects, obj, (_, wrong, fields, _, _) = load(folder/"negative")
    assert wrong == body
    _, _, s, _ = fields[6]
    q, (j, x, _) = old["resolve"](objects, obj, s)
    assert q.bytes(j)[x:x+9] == b"gas_limiX"
    try:
        base["data_ref"](t, objects, obj, s, 0x7d0691)
    except AssertionError:
        print("Rejected gas_limiX with identical text, all byte flips, omitted fields and wrong bounds")
    else:
        raise AssertionError("accepted changed key")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = elf.Target()
    print("node115", elf.SHA)
    code, report = measure(target, args.folder)
    controls(target, args.folder, code, report["records"][0])
    for filename, content in [("bodies.bin", code), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE/filename
        if args.write:
            path.write_bytes(content)
        assert path.read_bytes() == content
        print(filename, sha(content))
