"""RE-008 #3928. CStaking map dispatch, result layout and cleanup edges."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
profile = runpy.run_path(str(ITEMS/"RE-008-staking-epoch-json/verify.py"))
state, visitors, sha = (profile[k] for k in ("state", "visitors", "sha"))
trace = runpy.run_path(str(ITEMS/"RE-001-node115-staking-map-closure/trace.py"))
v = trace["v"]
A, END = 0x1d793e0, 0x1d7f619
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def dispatch(t, obj, fn, defs):
    _, code, fields, section, _ = fn
    rel = {x: (k, s, d) for x, k, s, d in fields}
    x, (kind, sym, add) = next(iter(rel.items()))
    assert kind == 2 and add == -4 and x == 259
    jumps = obj.relocs[sym["st_shndx"]]
    assert sorted(jumps) == list(range(0, 108, 4))
    table = []
    for off, (kind, sym, add) in sorted(jumps.items()):
        assert kind == 2 and sym["st_shndx"] == section
        table.append(sym["st_value"]+add-off)

    def read(q, n):
        k, s, d = rel[v.field(q)]
        assert k == 2
        owner, s = (obj, s) if isinstance(s["st_shndx"], int) else defs[s.name]
        sec, pos, _ = owner.referent(s, d+4)
        return owner.bytes(sec)[pos:pos+n]

    def callee(q):
        k, s, d = rel[v.field(q)]
        assert k in (4, 9) and d == -4
        return s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")

    er, = {s.name for k, s, d in rel.values() if '6custom' in s.name and '9Arguments' in s.name}
    built = trace["dispatch"](code, 0, table, read, callee, er)
    raw = t.read(A, END-A)
    target = trace["jump_table"](t, 0x5cf260, 27)
    assert visitors.rel(t, A+259) == 0x5cf260

    def check(indices):
        native = trace["dispatch"](raw, A, indices, lambda q, n: t.read(v.destination(q), n),
                                   v.destination, 0x2e31fb0)
        assert [r["name"] for r in built["rows"]] == [r["name"] for r in native["rows"]]
        return native

    native = check(target)
    v.rejected(lambda: check(target[:-1]))
    v.rejected(lambda: check(target[:24]+[target[25], target[24], target[26]]))
    return native, built


def layout(code, start, copy, offsets, names):
    ops = list(MD.disasm(code, start))
    j, = [j for j, q in enumerate(ops) if q.address == copy]
    assert ops[j].mnemonic == "call" and ops[j-1].op_str == "rdi, r12"
    assert ops[j-2].op_str == "r12, qword ptr [rsp + 0x50]"
    assert ops[j-3].op_str == "edx, 0x88" and ops[j-4].mnemonic == "lea"
    assert ops[7].op_str == "qword ptr [rsp + 0x50], rdi"
    writes = [[0, 136, copy-start, ops[j].bytes.hex()]]
    for q in ops[j+1:]:
        if q.mnemonic == 'jmp':
            break
        assert q.mnemonic.startswith(('mov', 'lea'))
        dst = q.operands[0]
        if dst.type == cs.CS_OP_MEM:
            assert q.reg_name(dst.mem.base) == 'r12' and not dst.mem.index
            writes.append([dst.mem.disp, dst.size, q.address-start, q.bytes.hex()])
    ret = int(q.op_str, 16)
    assert next(i.op_str for i in ops if i.address == ret).startswith("rsp, ")
    assert sorted(i for x, n, *_ in writes for i in range(x, x+n)) == list(range(0x35d))
    size, *starts = offsets
    assert size == 0x360 and len(starts) == len(set(starts)) == 26 and min(starts) == 0
    rows = {}
    for field, s in zip(names, starts, strict=True):
        end = min(x for x in starts+[0x35d] if x > s)
        parts = [r for r in writes if s <= r[0] < end]
        assert sum(r[1] for r in parts) == end-s
        rows[field] = parts
    assert [min(r[0] for r in rows[key]) for key in ("gms", "vms", "lsc", "allow_all_validators")] == [
        0x340, 0x348, 0x350, 0x35c]
    return rows


def lsda(blob, ops):
    pos = 2

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            x = blob[pos]
            pos += 1
            value |= (x & 127) << shift
            if x < 128:
                return value
        raise ValueError("LSDA integer")

    assert blob[:2] == b'\xff\x9b'
    tail = uleb()+pos
    assert blob[pos] == 1
    pos += 1
    end = uleb()+pos
    assert end <= tail <= len(blob)
    ranges = []
    while pos < end:
        start, width, pad, action = [uleb() for _ in range(4)]
        assert start in ops and start+width in ops and pad in ops
        assert not ranges or start >= ranges[-1][1]
        ranges.append([start, start+width, pad, action])
    assert pos == end
    return dict(bytes=blob[:tail].hex(), ranges=ranges)


def analyze(t, path):
    _, funcs, defs = profile["load"](path)
    (obj, fn), = [(o, f) for n, (o, f) in funcs.items() if '8CStaking' in n and '9visit_map' in n
               and '9MapAccess' in n and "7StrRead" in n]
    name, code, fields, sec, pos = fn
    assert pos == 0 and len(code) == 25717 and len(fields) == 361
    raw = t.read(A, END-A)
    assert t.fde[A] == END and A+1 not in t.fde and t.read(END, 1) == b'\xcc'
    caller = 0x1e91f0b
    assert caller in v.instructions(t.read(0x1e91e20, t.fde[0x1e91e20]-0x1e91e20), 0x1e91e20)
    assert t.read(caller, 1) == b'\xe8' and visitors.rel(t, caller+1) == A != visitors.rel(t, caller+2)
    native, built = dispatch(t, obj, fn, defs)
    names = [r['name'] for r in native['rows'][:-1]]
    owner, sym = defs["STAKING_OFFSETS"]
    offsets = struct.unpack("<27Q", owner.bytes(sym['st_shndx']))
    copy, = [x-2 for x, k, s, d in fields if k == 9 and s.name == 'memcpy' and x > 14000]
    left = layout(code, 0, copy, offsets, names)
    right = layout(raw, A, 0x1d7e3b8, offsets, names)
    assert {key: [r[:2] for r in left[key]] for key in names} == {
        key: [r[:2] for r in right[key]] for key in names}
    hdr = t.sec[".eh_frame_hdr"][0]
    start, off = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(A), 8))
    fde = hdr+off
    assert hdr+start == A == visitors.rel(t, fde+8)-4
    assert t.read(fde+12, 5) == struct.pack("<IB", END-A, 4)
    va = visitors.rel(t, fde+17)-4
    section, = [j for j, s in enumerate(obj.sections) if s.name == ".gcc_except_table."+name]
    aops, bops = v.instructions(raw, 0), v.instructions(code, 0)
    aeh = lsda(t.read(va, 720), aops)
    beh = lsda(obj.bytes(section), bops)
    cmap = {v.field(bops[x-1]): s.name or obj.sections[s['st_shndx']].name.removeprefix(".text.")
            for x, k, s, d in fields if k == 4}
    dst = {c: n for c, n in [(x["callee"], y["callee"]) for x, y in zip(native['rows'], built['rows'])]}
    bysymbol = {n: c for c, n in dst.items()}
    used = Counter(v.destination(q)+A for q in aops.values() if q.mnemonic=='call' and q.bytes[0]==232)
    evidence = {}
    for n in dict.fromkeys(cmap.values()):
        if n == '_Unwind_Resume':
            bysymbol[n] = 0x63f0a50
            continue
        child, f = funcs[n]
        if n in bysymbol:
            reason = 'dispatch'
        elif '10peek_error' in n:
            bysymbol[n], reason = 0x1d75420, 'peek_error'
        elif '12EpochTracker' in n:
            assert 'drop_in_place' in n
            bysymbol[n] = 0x1d95f80 if '16CValidatorStakes' in n else 0x1d9de50
            reason = 'epoch layout'
        else:
            hits = [b for b in used if b in t.fde and t.fde[b]-b == len(f[1])
                    and profile["shared"]["helper"](t, b, f)["qualified"]]
            reason = 'unique within direct calls'
            if len(hits) > 1:
                assert len(hits) == 2 and len(f[1]) in (39, 43)
                x, = [x for x, k, _, _ in f[2] if k == 4]
                edge, = [s.name or child.sections[s['st_shndx']].name.removeprefix(".text.")
                         for _, k, s, d in f[2] if k == 4]
                nested = funcs[edge][1]
                hits = [b for b in hits if profile['shared']['helper'](
                    t, visitors.rel(t, b+x), nested)['qualified']]
                reason = 'nested tree'
            bysymbol[n], = hits
        b = bysymbol[n]
        h = profile["shared"]["helper"](t, b, f)
        if h["qualified"]:
            mask = {j for x, k, _, d in f[2] for j in range(x, x+4)}
            assert 0 not in mask and all(k in (2, 4, 9) for x, k, s, d in f[2])
            target = t.read(b, len(f[1]))
            h.update(raw_equal=sum(i == j for i, j in zip(f[1], target)), nonfield=len(target)-len(mask))
            assert not visitors.matches(bytes([f[1][0]^1])+f[1][1:], target, h['fields'])
        assert hex(b) not in evidence
        evidence[hex(b)] = dict(symbol=n, pairing=reason, **h)
    assert set(bysymbol.values()) == set(used)
    got = {'parse_str': 0x64e08f8, '_rjem_sdallocx': 0x64df4a0, 'memcpy': 0x64df508,
           'jail_votes': 0x64e2778, 'panic_const_add_overflow': 0x64df520, 'panic_in_cleanup': 0x64df4c0}
    for x, k, s, d in fields:
        if k == 9:
            cmap[x] = s.name
            bysymbol[s.name], = [b for part, b in got.items() if part in s.name]
    assert cmap[copy+2] == 'memcpy' and v.destination(aops[0x1d7e3b8-A])+A == 0x64df508
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        dyn = elf.get_section_by_name(".dynsym")
        idx = next(i for i, s in enumerate(dyn.iter_symbols()) if s.name == "memcpy")
        assert struct.pack("<QQq", 0x64df508, idx << 32 | 6, 0) in elf.get_section_by_name(".rela.dyn").data()
    assert set(got.values())-{0x64df508} <= t.rel.keys()

    def sites(ops, eh, original):
        result = defaultdict(list)
        for x, q in ops.items():
            if q.mnemonic != "call":
                continue
            assert q.bytes[0] == 232 or q.bytes[:2] == b'\xff\x15'
            dst = v.destination(q)+A if original else bysymbol[cmap[v.field(q)]]
            desc = [j for j, (lo, hi, _, _) in enumerate(eh['ranges']) if lo <= x < hi]
            assert len(desc) <= 1
            result[hex(dst)].append([x, q.bytes.hex(), desc[0] if desc else None])
        return dict(result)

    acalls, bcalls = sites(aops, aeh, True), sites(bops, beh, False)
    assert acalls.keys() == bcalls.keys()
    delta = {k: len(bcalls[k])-len(a) for k, a in acalls.items() if len(a) != len(bcalls[k])}
    assert delta == {'0x64df4a0': 2, '0x1d9de50': 1, '0x2474870': 2}
    assert len(evidence) == 52 and sum(h["qualified"] for h in evidence.values()) == 39
    assert len(dst) == 22
    assert len(aeh["ranges"]) == 90
    # Two table entries use the same clock reader but populate distinct buffers.
    clocks = {}
    for i, base in ((10, 0x300), (11, 0x2c0)):
        entry = native["rows"][i]
        assert entry["callee"] == 0x2d87af0
        ins = list(MD.disasm(raw[entry["call"]:entry["call"]+90], A+entry["call"]))
        assert [q.mnemonic for q in ins[:13]] == [
            "call", "mov", "mov", "cmp", "je", "lea", "movdqu", "lea", "movdqu", "mov", "mov", "jmp", "cmp"]
        assert ins[7].disp == base+8 and ins[9].disp == base and ins[10].disp == base+8
        assert ins[11].op_str == "0x1d79531"
        clocks[entry["name"]] = dict(slot=base, code=b''.join(q.bytes for q in ins[:12]).hex())
    defaults = {}
    for key, pc, address, value in [('gms', 0x1d7e365, 0x459ac0, 86400.0),
                                    ('vms', 0x1d7e392, 0x4599f8, 864000.0)]:
        op = aops[pc-A]
        assert v.destination(op)+A == address and struct.unpack('<d', t.read(address, 8))[0] == value
        slot = aops[pc-A+op.size].op_str.split(', ')[0]
        store, = right[key]
        load = aops[store[2]-9]
        assert load.mnemonic == 'movsd' and load.op_str.endswith(slot)
        matches = []
        for x, k, s, add in fields:
            if k != 2 or not copy-120 < x < copy:
                continue
            ob, sy = (obj, s) if isinstance(s['st_shndx'], int) else defs[s.name]
            j, loc, _ = ob.referent(sy, add+4)
            if ob.bytes(j)[loc:loc+8] == struct.pack("<d", value):
                matches.append(x)
        x, = matches
        slot2 = bops[x+4].op_str.split(', ')[0]
        assert bops[left[key][0][2]-9].op_str.endswith(slot2)
        defaults[key] = dict(target=[pc, address, slot], compiled=[x, slot2], value=value)
    # Check the negative controls against boundaries, data and the success copy itself.
    wrong = bytearray(raw)
    wrong[right["allow_all_validators"][0][2]+4] ^= 1
    v.rejected(lambda: layout(wrong, A, 0x1d7e3b8, offsets, names))
    v.rejected(lambda: layout(raw, A, 0x1d7e3b8, offsets, names[:-2]+names[-2:][::-1]))
    v.rejected(lambda: lsda(bytes.fromhex(aeh['bytes'])[:-1], aops))
    assert t.read(A-1, len(raw)) != raw != t.read(A+1, len(raw))
    assert sha(raw) == 'b61907d78b96b2451f187bebbc48e32745b259fd8921bc0d28b1938f819ab1c2'
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    loc, = [x for x, (k, s, d) in obj.relocs[eh].items() if k == 2 and s["st_shndx"] == sec and not d]
    n, = struct.unpack_from("<I", obj.bytes(eh), loc-8)
    cf = obj.bytes(eh)[loc-8:loc-4+n]
    assert cf[12:17] == struct.pack("<IB", len(code), 4)
    assert cf[21:] != t.read(fde+21, 63)
    assert (fde, va) == (0x10aeeec, 0x1c742c)
    assert len(beh["ranges"]) == 97
    assert sum(map(len, right.values())) == 60
    assert all(x[3] == y[3] for key in names if key != "stakes"
               for x, y in zip(left[key], right[key], strict=True))
    record = dict(start=A, end=END, caller=[caller, t.read(caller, 5).hex()],
                  target_body_sha256=sha(raw), source_body_sha256=sha(code), symbol=name,
                  layout=offsets, defaults=defaults, clocks=clocks, helpers=evidence, delta=delta,
                  dispatch_destinations=sorted(map(hex, dst)), got={s: [x, t.rel.get(x)] for s, x in got.items()},
                  native=dict(dispatch=native, output=right, fde=fde, eh_frame=t.read(fde, 84).hex(),
                              lsda=va, exception_table=aeh, calls=acalls),
                  compiled=dict(dispatch=built, output=left, eh_frame=cf.hex(), exception_table=beh,
                                calls=bcalls, fields=[[x, k, s.name or obj.sections[s["st_shndx"]].name,
                                                       d] for x, k, s, d in fields]))
    return record, code


def epoch(t, path, addr):
    _, funcs, _ = profile["load"](path)
    tag = "16CValidatorStakes" if addr == 0x1d95f80 else "8BTreeSet"
    (parent, outer), = [pair for n, pair in funcs.items() if "8CStaking" in n and "9visit_map" in n
                and "7StrRead" in n and "9MapAccess" in n]
    sites = []
    for x, k, s, d in outer[2]:
        if k != 4:
            continue
        n = s.name or parent.sections[s["st_shndx"]].name.removeprefix(".text.")
        if "12EpochTracker" in n and "drop_in_place" in n and tag in n:
            sites.append((x, n))
    assert len(sites) == 4 and len({n for x, n in sites}) == 1
    obj, f = funcs[sites[0][1]]
    h = profile["shared"]["helper"](t, addr, f)
    assert h["qualified"] and h["length"] == (133 if tag == "16CValidatorStakes" else 327)
    refs = []
    for x, k, s, d in f[2]:
        assert d == -4 and k in (4, 9)
        label = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        b = visitors.rel(t, addr+x)
        item = dict(field=x, symbol=label, destination=hex(b))
        if k == 4 and label in funcs:
            item["helper"] = profile["shared"]["helper"](t, b, funcs[label][1])
        elif k == 9:
            assert b in (0x64df4a0, 0x64df4c0)
            item['pointee'] = hex(t.rel[b])
        else:
            assert label == '_Unwind_Resume' and b == 0x63f0a50
        refs.append(item)
    assert not visitors.matches(f[1], t.read(addr+1, h["length"]), h["fields"])
    assert not visitors.matches(f[1], t.read(addr, h["length"]-1), h["fields"])
    h.update(symbol=f[0], refs=refs, code=f[1].hex(), outer_calls=[x-1 for x, _ in sites],
             outer_sha256=sha(outer[1]), outer_length=len(outer[1]))
    return h


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    p = argparse.ArgumentParser()
    p.add_argument("builds", nargs=3, type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    t = state.Target()
    a, b, control = args.builds
    r, code = analyze(t, a)
    assert (r, code) == analyze(t, b)
    stakes = epoch(t, a, 0x1d95f80)
    assert stakes == epoch(t, b, 0x1d95f80)
    jailed = epoch(t, control, 0x1d9de50)
    assert jailed["outer_length"] == 25512 and stakes["outer_sha256"] == sha(code)
    r["epoch_drops"] = {"0x1d95f80": stakes, "0x1d9de50": jailed}
    print("node #115 Linux x86-64", state.SHA)
    data = json.dumps(dict(target_sha256=state.SHA, records=[r]), sort_keys=True, indent=1)+"\n"
    for file, blob in [("bodies.bin", code), ("census.json", data.encode())]:
        if args.write:
            (HERE/file).write_bytes(blob)
        assert blob == (HERE/file).read_bytes()
        print(file, sha(blob))
    assert [q["helper"]["qualified"] for q in stakes["refs"] if "helper" in q] == [True, True, False, False]
    assert [q["helper"]["qualified"] for q in jailed["refs"] if "helper" in q] == [True]*4
    print(hex(A), "extent mismatch", len(code), "vs", END-A)
    for k in ("native", "compiled"):
        row = r[k]
        print(k, sum(map(len, row["calls"].values())), "calls,", len(row["exception_table"]["ranges"]), "LSDA ranges")
    print("Extra compiled calls", r["delta"])
    print("39/52 direct helpers agree outside fields including",
          sum(r['helpers'][x]['qualified'] for x in r['dispatch_destinations']), "of 22 dispatch destinations")
    for addr, h in r["epoch_drops"].items():
        print(addr, h["length"], "bytes from", h["outer_length"], "byte reader, nested",
              [(q["destination"], q["helper"]["qualified"]) for q in h["refs"] if "helper" in q])
    print("Two matching builds, 26 fields, 59 equal store encodings, one memcpy. Negative controls passed.")
