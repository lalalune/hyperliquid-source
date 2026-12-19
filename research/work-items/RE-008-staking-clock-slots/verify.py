"""RE-008 #3928. Distinguish signer clocks and staged rewards in the JSON visitor."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
model = runpy.run_path(str(HERE.parent/"RE-008-staking-profile-rows/verify.py"))
visitor = runpy.run_path(str(HERE.parent/"RE-008-staking-cstaking-json-map/verify.py"))
v, A, END = (visitor[k] for k in ("v", "A", "END"))
state, shared, sha = (model[k] for k in ("state", "shared", "sha"))
NONE = (1 << 63) + 1
CLOCK = ("7CSigner", "4Time")
REWARD = ("10CValidator", "3Wei")
# Dispatch index, stack slots (target and probe), output, reader.
ROWS = [(10, 0x300, 0x1d8, 0x1a8, 0x2d87af0),
        (11, 0x2c0, 0x1f8, 0x1c8, 0x2d87af0),
        (15, 0x320, 0x320, 0x208, 0x2d6d570)]


def block(ops, pc, spec):
    """Check all operands except explicit branch/call destinations."""
    out = []
    for line in spec.split(";"):
        q = ops[pc]
        assert line == (q.mnemonic if line in ("call", "je", "jne", "ja", "jae", "jo", "jmp")
                        else q.mnemonic+" "+q.op_str), (hex(pc), line, q.mnemonic, q.op_str)
        out.append(q)
        pc += q.size
    return out


def raw(seq):
    return [hex(seq[0].address), b"".join(q.bytes for q in seq).hex()]


def next_pc(q):
    return q.address+q.size


def dest(q):
    return int(q.op_str, 16)


def replacement(word):
    # NEG overflows only on INT64_MIN. The equal and zero tests follow in order.
    assert 0 <= word < 1 << 64
    if word == 1 << 63:
        return "tree"
    if word == NONE or word == 0:
        return "store"
    return "release"


def path(ops, row, slot, output, writes, extra, symbols):
    start = min(ops)
    block(ops, start+0x16, f"movabs rbp, {NONE:#x}")
    init = [q for pc, q in ops.items() if pc < start+0xd0 and q.mnemonic == "mov"
            and q.op_str == f"qword ptr [rsp + {slot:#x}], rbp"]
    assert len(init) == 1
    scan = block(ops, start+row["offset"],
        f"cmp qword ptr [rsp + {slot:#x}], rbp;jne;mov rcx, qword ptr [r12 + 0x20];"
        "mov rax, qword ptr [r12 + 0x28];cmp rax, rcx;jae;mov rdx, qword ptr [r15];"
        "inc rax;neg rcx;movzx esi, byte ptr [rdx + rax - 1];cmp rsi, 0x3a;ja;"
        "movabs rdi, 0x100002600;bt rdi, rsi;jae;mov qword ptr [r12 + 0x28], rax;"
        "lea rsi, [rcx + rax];inc rsi;inc rax;cmp rsi, 1;jne;jmp")
    assert dest(scan[1]) == start+row["duplicate"] and dest(scan[20]) == scan[9].address
    assert dest(scan[5]) == dest(scan[21]) and dest(scan[14]) == start+row["colon"]
    first, second = ("r12", "r15") if extra else ("rcx", "rax")
    read = block(ops, dest(scan[14]),
        "cmp rsi, 0x3a;jne;test rax, rax;je;mov qword ptr [r12 + 0x28], rax;"
        "lea rdi, [rsp + 0x108];mov rsi, r12;call;"
        f"mov {first}, qword ptr [rsp + 0x108];mov {second}, qword ptr [rsp + 0x110];"
        f"cmp {first}, rbp;je")
    assert dest(read[1]) == dest(scan[11]) and read[7].address == start+row["call"]
    assert read[7].bytes[0] == 232 and 0x108+32 <= slot
    result = dict(init=raw(init), scan=raw(scan), read=raw(read), entry=row, slot=slot, output=output)
    pc = next_pc(read[-1])
    if extra:
        check = block(ops, pc, "lea rax, [rsp + 0x118];movups xmm0, xmmword ptr [rax];"
            "movaps xmmword ptr [rsp + 0x190], xmm0;"
            f"mov rsi, qword ptr [rsp + {slot:#x}];mov rax, rsi;neg rax;jo;cmp rsi, rbp;je;"
            f"test rsi, rsi;je;mov rdi, qword ptr [rsp + {slot+8:#x}];shl rsi, 5;xor edx, edx;call;jmp")
        tree = block(ops, dest(check[6]), f"lea rdi, [rsp + {slot+8:#x}];call")
        pc = dest(check[8])
        assert 0x190+16 <= slot and pc == dest(check[10]) == dest(check[15]) == next_pc(tree[1])
        assert symbols[v.field(check[14])] == (9, "_rjem_sdallocx")
        k, name = symbols[v.field(tree[1])]
        assert k == 4 and all(s in name for s in (*CLOCK, "8BTreeMap", "4drop"))
        result.update(check=raw(check), tree=raw(tree), skipped=[hex(q.address) for q in (check[14], tree[1])])
        store = block(ops, pc, f"mov qword ptr [rsp + {slot:#x}], r12;mov qword ptr [rsp + {slot+8:#x}], r15;"
            f"movdqa xmm0, xmmword ptr [rsp + 0x190];lea rax, [rsp + {slot+8:#x}];"
            "movdqu xmmword ptr [rax + 8], xmm0;jmp")
    else:
        store = block(ops, pc, "lea rdx, [rsp + 0x118];movdqu xmm0, xmmword ptr [rdx];"
            f"lea rdx, [rsp + {slot+8:#x}];movdqu xmmword ptr [rdx + 8], xmm0;"
            f"mov qword ptr [rsp + {slot:#x}], rcx;mov qword ptr [rsp + {slot+8:#x}], rax;jmp")
    assert dest(store[-1]) == start+0x151 and dest(read[11]) in ops
    assert sorted(w[:2] for w in writes) == [[output, 16], [output+16, 16]]
    emit = block(ops, start+min(w[2] for w in writes)-16,
        f"movups xmm0, xmmword ptr [rsp + {slot:#x}];movups xmm1, xmmword ptr [rsp + {slot+16:#x}]")
    for off, size, pos, _ in writes:
        emit += block(ops, start+pos, f"movups xmmword ptr [r12 + {off:#x}], xmm{(off-output)//16}")
    assert all(next_pc(q) == n.address for q, n in zip(emit, emit[1:]))
    result.update(store=raw(store), emit=raw(emit))
    return result


def cleanup(ops, sites, clock):
    """Track both stack copies and the final argument setup at each direct call."""
    native = min(ops) == A
    out = []
    if clock:
        pairs = ([(0x1d7c45b, 0x300, 0x5c0), (0x1d7c511, 0x2c0, 0x620)] if native else
                 [(0x3160, 0x1d8, 0x5c0), (0x3216, 0x1f8, 0x5e0)])
        for pc, src, dst in pairs:
            out.append(raw(block(ops, pc,
                f"movdqu xmm0, xmmword ptr [rsp + {src:#x}];movups xmm1, xmmword ptr [rsp + {src+16:#x}];"
                f"movaps xmmword ptr [rsp + {dst+16:#x}], xmm1;movdqa xmmword ptr [rsp + {dst:#x}], xmm0")))
        slots = ([0x2c0, 0x5c0, 0x620, 0x5c0, 0x2c0, 0x300] if native else
                 [0x5e0, 0x5c0, 0x5e0, 0x5c0, 0x1f8, 0x1d8])
    else:
        slots = [0x320]*3
    previous = {next_pc(q): q for q in ops.values()}
    for pc, slot in zip(sites, slots, strict=True):
        q = previous[pc]
        seq = [q, ops[pc]]
        if (q.mnemonic, q.op_str) == ("mov", "r13d, eax"):
            q = previous[q.address]
            seq.insert(0, q)
        assert (q.mnemonic, q.op_str) == ("lea", f"rdi, [rsp + {slot:#x}]")
        out.append(raw(seq))
    return out


def drops(t, funcs, native, probe, symbols):
    data = {}
    for ty, parent, child, count, sizes in [
        (CLOCK, 0x1d93c20, 0x2474870, 6, [0x170, 0x1d0]),
        (REWARD, 0x1d98570, 0x2474d20, 3, [0x140, 0x1a0]),
    ]:
        sites = [pc for pc, q in native.items() if q.bytes[0] == 232 and v.destination(q) == parent]
        refs = [(x, n) for x, (k, n) in symbols.items()
                if k == 4 and all(s in n for s in (*ty, "13drop_in_place", "5L1Map"))]
        assert len(refs) == len(sites) == count
        name, = {n for _, n in refs}
        assert all(probe[x-1].bytes[0] == 232 for x, _ in refs)
        for a in (parent, child):
            o, f = funcs[name]
            mask = shared["helper"](t, a, f)
            assert mask["qualified"] and all(s in name for s in ty)
            code = f[1]
            target = t.read(a, len(code))
            ops = shared["instructions"](t, a)
            placed = bytearray(code)
            fields = []
            for x, k, s, add in f[2]:
                q, = [q for q in ops.values() if ("rip" in q.op_str or q.bytes[0] in (232, 233))
                      and v.field(q) == a+x]
                dst = v.destination(q)
                assert add == -4 and code[x:x+4] == bytes(4)
                if k == 4:
                    assert a == parent and x == 16 and dst == child and "8BTreeMap" in s.name
                    name = s.name
                elif k == 9:
                    sym, pointee = {0x64df4a0: ("_rjem_sdallocx", 0x635de30),
                                    0x64df830: ("unwrap_failed", 0x1680c10)}[dst]
                    assert sym in s.name and t.rel[dst] == pointee
                else:
                    assert (k, dst) == (2, 0x642fba8)
                    sec, pos, _ = o.referent(s, 0)
                    assert pos == 0 and o.bytes(sec) == t.read(dst, 24)
                    (off, (kind, ref, disp)), = o.relocs[sec].items()
                    assert (off, kind) == (0, 1)
                    sec, pos, _ = o.referent(ref, disp)
                    length = int.from_bytes(t.read(dst+8, 8), "little")
                    path_bytes = o.bytes(sec)[pos:pos+length]
                    assert path_bytes == t.read(t.rel[dst], length) and path_bytes.endswith(b".rs")
                    data["location"] = [path_bytes.decode(), t.read(dst+16, 8).hex()]
                fields.append([x, k, s.name, hex(dst), q.bytes.hex()])
                struct.pack_into("<i", placed, x, dst-a-x-4)
            assert placed == target
            for x, *_ in fields:
                placed[x] ^= 1
                assert model["visitors"].matches(code, placed, mask["fields"]) and placed != target
                placed[x] ^= 1
            data[hex(a)] = dict(symbol=f[0], code=code.hex(), edges=fields, mask=mask,
                raw_equal=sum(i == j for i, j in zip(code, target)), frame=model["tree"]["frame"](t, a, o, f[3]))
            if a == parent:
                data[hex(a)].update(target_arguments=cleanup(native, sites, ty == CLOCK),
                                    probe_arguments=cleanup(probe, [x-1 for x, _ in refs], ty == CLOCK))
            else:
                moves = [q for q in ops.values() if q.mnemonic == "mov" and q.op_str.startswith("esi, 0x")]
                assert sorted(set(int(q.op_str.split(", ")[1], 16) for q in moves)) == sizes
                data[hex(a)]["sizes"] = [raw([q]) for q in moves]
                other = 0x2474d20 if ty == CLOCK else 0x2474870
                assert not shared["helper"](t, other, f)["qualified"]
    assert data["0x1d93c20"]["code"] == data["0x1d98570"]["code"]
    return data


def compare(t, directory):
    _, funcs, defs = model["model"]["p"]["load"](directory)
    (obj, fn), = [(o, f) for n, (o, f) in funcs.items()
                  if all(x in n for x in ("8CStaking", "9visit_map", "7StrRead"))]
    _, code, fields, _, pos = fn
    assert (len(code), len(fields), pos) == (25512, 360, 0)
    assert t.fde[A] == END and t.read(END, 1) == b"\xcc"
    target = t.read(A, END-A)
    native, built = visitor["dispatch"](t, obj, fn, defs)
    caller = 0x1e91e20
    site = 0x1e91f0b
    q = shared["instructions"](t, caller)[site]
    assert q.bytes[0] == 232 and v.destination(q) == A
    (co, cf), = [(o, f) for n, (o, f) in funcs.items() if "8CStaking" in n and len(f[1]) == t.fde[caller]-caller
           and shared["helper"](t, caller, f)["qualified"]]
    s, = [s for x, k, s, add in cf[2] if (x, k, add) == (site+1-caller, 4, -4)]
    assert (s.name or co.sections[s["st_shndx"]].name.removeprefix(".text.")) == fn[0]
    if isinstance(s["st_shndx"], int):
        assert co is obj and s["st_shndx"] == fn[3]
    left, right = shared["instructions"](t, A), v.instructions(code, 0)
    symbols = {x: (k, s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text."))
               for x, k, s, add in fields if k in (4, 9) and add == -4}
    owner, sym = defs["STAKING_OFFSETS"]
    offsets = struct.unpack("<27Q", owner.bytes(sym["st_shndx"]))
    names = [r["name"] for r in native["rows"][:-1]]
    copy, = [x-2 for x, (k, name) in symbols.items() if k == 9 and name == "memcpy" and x > 14000]
    outputs = [visitor["layout"](target, A, 0x1d7e3b8, offsets, names),
               visitor["layout"](code, 0, copy, offsets, names)]
    paths = {}
    for i, a, b, out, reader in ROWS:
        key = names[i]
        x, y = native["rows"][i], built["rows"][i]
        assert offsets[i+1] == out and x["callee"] == reader
        assert symbols[y["call"]+1] == (4, y["callee"])
        assert all(s in y["callee"] for s in (REWARD if i == 15 else CLOCK))
        reader_fn = funcs[y["callee"]][1]
        mask = shared["helper"](t, reader, reader_fn)
        assert not mask["qualified"] and mask["length"] != mask["target_length"]
        paths[key] = dict(target=path(left, x, a, out, outputs[0][key], False, {}),
                          probe=path(right, y, b, out, outputs[1][key], i != 15, symbols), reader=mask)
        v.rejected(lambda: path(left, x, a+8, out, outputs[0][key], False, {}))
        v.rejected(lambda: path(right, y, b, out+16, outputs[1][key], i != 15, symbols))
    counts = [sum(q.mnemonic == "call" for q in ops.values()) for ops in (left, right)]
    assert counts == [221, 225]
    for dst, token, expected in [(0x2474870, (*CLOCK, "8BTreeMap", "4drop"), (2, 4)),
                                 (0x64df4a0, ("_rjem_sdallocx",), (15, 17))]:
        a_count = sum(q.mnemonic == "call" and v.destination(q) == dst for q in left.values())
        b_count = sum(q.mnemonic == "call" and all(x in symbols[v.field(q)][1] for x in token)
                      for q in right.values())
        assert (a_count, b_count) == expected
    assert [replacement(k) for k in (0, 1, 1 << 63, NONE, NONE+1)] == [
        "store", "release", "tree", "store", "release"]
    return dict(target_sha256=state.SHA, caller=raw([q]), hashes=[sha(target), sha(code)],
                lengths=[len(target), len(code)], calls=counts, paths=paths, drops=drops(t, funcs, left, right, symbols))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = state.Target()
    result = compare(t, args.builds[0])
    assert result == compare(t, args.builds[1])
    data = (json.dumps(result, sort_keys=True, separators=(",", ":"))+"\n").encode()
    record = HERE/"records.json"
    if args.write:
        record.write_bytes(data)
    assert data == record.read_bytes()
    print("#115", state.SHA, "records.json", sha(data))
    print("visitor lengths", *result["lengths"], "calls", *result["calls"])
    for key, pair in result["paths"].items():
        print(key, pair["target"]["read"][0], pair["probe"]["read"][0], "skipped", *pair["probe"].get("skipped", []))
    for addr, row in result["drops"].items():
        if addr != "location":
            print(addr, row["raw_equal"], row["mask"]["length"], "fields", len(row["edges"]), row["frame"]["fde"])
