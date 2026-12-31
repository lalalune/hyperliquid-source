"""RE-011 #3918. Static comparisons of existing JSON wire fields. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-011-evm-compact-5b63c30/census.py"))
outer, elf, old, shared, sha, rel = (base[k] for k in ("outer", "elf", "old", "shared", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-json-fields-"
TX, PRETTY, COMPACT, PE, CE = 0x5b640d0, 0x5ae52c0, 0x5ae4b00, 0x50a0a40, 0x508f730
RESERVE, KEY, END, SYNTAX = 0x5963a10, 0x510d230, 0x5b56530, 0x64e0b08
PANIC = [0x91c251, 0x64a1eb8, 0x64df730]
OVERFLOW = [0x64bcba8, 0x64df520]
CASES = {
    TX: ("pretty", "TransactionSigned", 399,
         [0x93eaad, PE, 0x93eab6, KEY, 0x5b62270, END, SYNTAX, RESERVE] + PANIC + [RESERVE] + OVERFLOW),
    PE: ("pretty", "Pretty signature entry", 233, [KEY, PRETTY] + PANIC + [RESERVE]),
    PRETTY: ("pretty", "Pretty signature fields", 602,
             [0x93e375, KEY, 0x4fb31d0, 0x93e376, KEY, 0x4fb31d0, 0x93e36e, 0x50713e0,
              0x93e383, 0x50713e0, END, SYNTAX] + PANIC + [RESERVE]*3 + OVERFLOW),
    CE: ("vec", "Compact signature entry", 462,
         [0x50a3510, COMPACT, 0x91c251, 0x64a1ea0, 0x64df730] + [RESERVE]*4),
    COMPACT: ("compact", "Compact signature fields", 366,
              [0x93e375, 0x507dfb0, 0x93e376, 0x507dfb0, 0x93e36e, 0x509abb0,
               0x93e383, 0x509abb0, SYNTAX, RESERVE, RESERVE]),
}
LITERALS = {0x93eaad: b"signature", 0x93eab6: b"transaction", 0x93e375: b"r", 0x93e376: b"s",
            0x93e36e: b"yParity", 0x93e383: b"v"}
CALLS = {KEY: "serialize_key", 0x5b62270: "TransactionWire", END: "end_object",
         0x5c54800: "6syntax", RESERVE: "do_reserve_and_handle", 0x1680e60: "5panic",
         0x1681da0: "panic_const_add_overflow", PRETTY: "SignatureFields", COMPACT: "SignatureFields",
         0x50a3510: "format_escaped_str_contents", 0x4fb31d0: "U256",
         **{x: "serialize_entry" for x in (PE, 0x50713e0, 0x507dfb0, 0x509abb0)}}
SITES = [(0x5097b40, 0x5097cef, TX), (TX, 0x5b64135, PE), (PE, 0x50a0ad7, PRETTY),
         (0x5b64260, 0x5b642ac, CE), (CE, 0x508f829, COMPACT)]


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
                 boundary_basis="Complete #115 FDE, CFI, archive writer edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if a != TX:
            w["dependency"] = "vendored-crates"
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def select(objects, a):
    name = "SignatureFields" if a in (PRETTY, COMPACT) else "TransactionSigned"
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if f"..{name}$" in f[0] and "$GT$9serialize" in f[0]]
    if a in (PE, CE):
        _, kind, s, add = f[2][1]
        assert (kind, add) == (4, -4)
        o, f = old["fn_at"](objects, o, s)
        assert "serialize_entry" in f[0]
    return o, f


def helper(t, objects, obj, symbol, d):
    owner, (sym, code, fields, sec, pos) = old["fn_at"](objects, obj, symbol)
    assert CALLS[d] in sym
    native = t.read(d, t.fde[d]-d)
    result = dict(address=d, symbol=sym, target_length=len(native), candidate_length=len(code),
                  target_sha=sha(native), candidate_sha=sha(code))
    if len(code) == len(native):
        changes, _ = shared["compare"](code, native, fields)
        result.update(raw_unequal=changes, fields=[dict(offset=x, kind=k, to=rel(t, d+x))
                                                   for x, k, _, _ in fields])
        if d in (PE, PRETTY):
            expected, fn = select(objects, d)
            assert expected is owner and fn[3:] == (sec, pos)
    return result


def inspect(t, md, objects, a, offset):
    profile, name, size, expected = CASES[a]
    obj, (symbol, b, fields, sec, pos) = select(objects, a)
    assert pos == 0 and obj.bytes(sec) == b and len(b) == size
    assert t.starts.count(a) == 1 and t.fde[a] == a+size
    raw = t.read(a, size)
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, a, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-a: i for i in ins}
    data, rels, helpers, refs, got = [], [], {}, {}, {}
    for (x, k, s, add), d in zip(fields, expected, strict=True):
        assert rel(t, a+x) == d
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            assert i.mnemonic == ("lea" if k == 2 else "call")
        if k == 2:
            data.append(outer["constant"](t, objects, obj, s, d))
        else:
            if k == 9:
                got[d] = outer["GOT"][d]
                assert t.rel[d] == got[d]
            dest = got.get(d, d)
            if dest not in helpers:
                helpers[dest] = helper(t, objects, obj, s, dest)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    base["controls"](b, raw, rels, mask, t.read(a+1, size))
    print(f"{a:#x} {name} raw={size-len(diff)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    for h in helpers.values():
        print(hex(h["address"]), h["candidate_length"], h["target_length"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    return b, dict(start=a, end=a+size, source_offset=offset, symbol=symbol, name=name, profile=profile,
                   target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                   relocations=rels, helpers=list(helpers.values()), data=data, got=got, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("suffix")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    outer["DATA"].update(LITERALS)
    outer["LOCATIONS"].add(0x64a1ea0)
    edges = []
    for start, pc, dest in SITES:
        assert start <= pc <= t.fde[start]-5
        i = list(md.disasm(t.read(start, pc+5-start), start))[-1]
        assert (i.address, i.mnemonic, i.imm_size, i.operands[0].imm) == (pc, "call", 4, dest)
        edges.append(dict(parent=start, site=pc, raw=i.bytes.hex(), target=dest))
    bodies, rows = bytearray(), []
    for profile in ("pretty", "compact", "vec"):
        normal = outer["load"](args.folder / f"{profile}-{args.suffix}")
        if profile != "vec":
            wrong = outer["load"](args.folder / f"{profile}-key")
        for a in CASES:
            if CASES[a][0] != profile:
                continue
            body, row = inspect(t, md, normal, a, len(bodies))
            if a in (TX, COMPACT, PRETTY):
                assert body == select(wrong, a)[1][1]
                try:
                    inspect(t, md, wrong, a, len(bodies))
                except ValueError as exc:
                    assert str(exc).endswith("b'signaturX'" if a == TX else "b'yParitX'")
                    print("reject unchanged code", exc)
                else:
                    raise AssertionError("accepted renamed key")
            rows.append(row)
            bodies.extend(body)
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
