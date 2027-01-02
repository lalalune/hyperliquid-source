"""RE-001 #3906. Check both overflow sites from compiled visitors through their Location path."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, "research/work-items/RE-008-alt-state-decoders")
import census

JSON, SEQ = 0x647dd08, 0x6473f88
PATHS = {JSON: 0x4365e0, SEQ: 0x4366e1}
SLOT, PANIC = 0x64df520, 0x1681da0
FRESH = {
    JSON: (0x3731490, 0x3758270),
    SEQ: (0x3767400, 0x3768910, 0x376bf10, 0x376c890,
          0x3770ab0, 0x3773020, 0x3775e00, 0x3778b90),
}


def digest(b):
    return sha256(b).hexdigest()


def registry(want):
    root = json.loads(Path("research/byte-windows.json").read_text())
    result = {}
    for path in [None, *root["shards"]]:
        table = root if path is None else json.loads(Path(path).read_text())
        for w in table["windows"]:
            start = w["start"]
            if start in want:
                if not (start not in result and w["target"] == "node115"):
                    raise AssertionError()
                result[start] = w
    if not (result.keys() == want):
        raise AssertionError()
    return result


def compare(t, w):
    a = w["start"]
    end = t.fde[a]
    if not (w["end"] == end):
        raise AssertionError()
    native = t.read(a, end-a)
    s = w["source"]
    body = Path(s["path"]).read_bytes()
    if s["encoding"] == "hex":
        body = bytes.fromhex(body.decode())
    else:
        if not (s["encoding"] == "binary"):
            raise AssertionError()
    off = s.get("offset", 0)
    body = body[off:off+end-a]
    if not (digest(native) == w["target_body_sha256"]):
        raise AssertionError()
    if not (digest(body) == s["body_sha256"] and len(body) == len(native)):
        raise AssertionError()
    fields = w.get("relocations") or []
    if isinstance(fields, dict):
        doc = json.loads(Path(fields["path"]).read_text())
        for key in fields["pointer"]:
            doc = doc[key]
        fields = doc
    stats = census.byte_progress.compare(body, native, fields)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    return body, fields, stats


def rel32(t, field):
    return field + 4 + struct.unpack("<i", t.read(field, 4))[0]


def sites(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lane = sorted(a for a in t.fde if 0x372eed0 <= a < 0x377cfe0)
    if not (len(lane) == 422 and t.rel[SLOT] == PANIC):
        raise AssertionError()
    found = {}
    for a in lane:
        ops = list(md.disasm(t.read(a, t.fde[a]-a), a))
        if not (ops[-1].address + ops[-1].size == t.fde[a]):
            raise AssertionError()
        for i, op in enumerate(ops):
            if not any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in op.operands):
                continue
            loc = op.address + op.size + op.disp
            if loc not in PATHS:
                continue
            if not (a not in found and op.bytes[:3] == b"\x48\x8d\x3d"):
                raise AssertionError()
            call = ops[i+1]
            if not (call.bytes[:2] == b"\xff\x15" and call.address == op.address + 7):
                raise AssertionError()
            field = op.address + 3
            if not (rel32(t, field) == loc and rel32(t, field+6) == SLOT):
                raise AssertionError()
            j, = [k for k, ins in enumerate(ops) if ins.mnemonic == "je"
                  and ins.operands[0].imm == op.address]
            gate = ops[j-1]
            if loc == JSON:
                if not (gate.op_str == "rax, rax" and gate.mnemonic == "test"):
                    raise AssertionError()
                if not (ops[j-2].mnemonic == "jne" and ops[j-3].mnemonic == "cmp"):
                    raise AssertionError()
                if not (ops[j-3].operands[1].imm == 0x3a):
                    raise AssertionError()
            elif gate.mnemonic == "test":
                if not (ops[j-4].mnemonic == "inc"):
                    raise AssertionError()
                reg = ops[j-4].op_str
                if not (gate.op_str == f"{reg}, {reg}" and ops[j-2].mnemonic == "je"):
                    raise AssertionError()
            else:
                if not (gate.mnemonic == "cmp" and gate.op_str == "r14, -1"):
                    raise AssertionError()
            found[a] = loc, field-a, gate.address, gate.mnemonic, gate.size+ops[j].size
    if not (Counter(r[0] for r in found.values()) == {JSON: 49, SEQ: 36}):
        raise AssertionError()
    return found


def compiled(folder, glob):
    # ThinLTO can leave an undefined reference in the caller's codegen unit.
    objs = [census.Obj(p) for p in sorted(folder.glob(glob))]
    extern = {}
    for obj in objs:
        if not obj.st:
            continue
        for sym in obj.st.iter_symbols():
            if sym.name.startswith("anon.") and obj.referent(sym, 0):
                if not (sym.name not in extern):
                    raise AssertionError()
                extern[sym.name] = obj, sym

    def resolve(obj, sym, add):
        if not obj.referent(sym, 0):
            obj, sym = extern[sym.name]
        idx, start, _ = obj.referent(sym, add)
        return obj, idx, start

    for obj in objs:
        for fn in obj.funcs:
            if "visit_map" not in fn[0] and "visit_seq" not in fn[0]:
                continue
            for x, kind, sym, add in fn[2]:
                if kind != 2 or not (obj.referent(sym, 0) or sym.name in extern):
                    continue
                data, idx, pos = resolve(obj, sym, add+4)
                raw = data.bytes(idx)[pos:pos+24]
                if len(raw) != 24 or pos not in data.relocs[idx]:
                    continue
                k, ptr, delta = data.relocs[idx][pos]
                size, line, col = struct.unpack("<QII", raw[8:])
                if k != 1 or size not in (60, 64):
                    continue
                owner, sec, start = resolve(data, ptr, delta)
                path = owner.bytes(sec)[start:start+size]
                if path.endswith((b"/src/read.rs", b"/src/de/value.rs")):
                    if not ([r-pos for r in data.relocs[idx] if pos <= r < pos+24] == [0]):
                        raise AssertionError()
                    yield fn, x, raw, path


def check_build(root, t, found, checked):
    result = {}
    for label, loc, directory, pattern in (
        ("152", JSON, root/"json/152", "row_reads.row_reads*.rcgu.o"),
        ("154", JSON, root/"json/154", "row_reads.row_reads*.rcgu.o"),
        ("seq", SEQ, root/"seq/x86_64-unknown-linux-gnu/release/deps",
         "alt_state_decode_bin-*alt_state_decode*.o"),
    ):
        candidates = list(compiled(directory, pattern))
        for a in FRESH[loc]:
            body, fields, _ = checked[a]
            x = found[a][1]
            options = set()
            for fn, offset, raw, path in candidates:
                if fn[1] != body or offset != x:
                    continue
                if loc == JSON:
                    token = "11Unvalidated" if a == 0x3731490 else "3Wei"
                    if token not in fn[0]:
                        continue
                else:
                    if "SeqDeserializer" not in fn[0]:
                        continue
                obj = [(i, k, d) for i, k, s, d in fn[2]]
                if not (obj == [(r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in fields]):
                    raise AssertionError()
                callee, = [s.name for i, k, s, d in fn[2] if i == x+6 and k == 9]
                if not (callee.endswith("panic_const_add_overflow")):
                    raise AssertionError()
                options.add((raw, path))
            (raw, path), = options
            if not (t.rel[loc] == PATHS[loc] and t.read(PATHS[loc], len(path)) == path):
                raise AssertionError()
            target = t.read(loc, 24)
            if label == "154":
                if not (raw[:16] == target[:16] and raw[20:] == target[20:]):
                    raise AssertionError()
                if not (struct.unpack("<I", raw[16:20])[0] == 597):
                    raise AssertionError()
                if not (raw != target):
                    raise AssertionError()
            else:
                if not (raw == target and raw[:8] == bytes(8)):
                    raise AssertionError()
            result[label, a] = (raw, path)
    return result


def controls(t, found, checked, first):
    def resolves(blob, a, x, loc):
        def dest(i):
            return a+i+4+struct.unpack_from("<i", blob, i)[0]
        return dest(x) == loc and dest(x+6) == SLOT and t.rel[SLOT] == PANIC

    for a, (loc, x, gate, _, n) in found.items():
        body, fields, _ = checked[a]
        native = t.read(a, len(body))
        if not (resolves(native, a, x, loc)):
            raise AssertionError()
        if not (not resolves(native, a+1, x, loc)):
            raise AssertionError()
        for i in (x, x+6):
            wrong = bytearray(native)
            wrong[i] ^= 1
            if not (not resolves(wrong, a, x, loc)):
                raise AssertionError()
            masked = any(r["offset"] == i for r in fields)
            if not (census.byte_progress.compare(body, bytes(wrong), fields)["relocation_qualified"] == masked):
                raise AssertionError()
        wrong = bytearray(native)
        wrong[gate-a+n-5] ^= 1  # near JE -> JNE
        if not (native[gate-a+n-6:gate-a+n-4] == b"\x0f\x84"):
            raise AssertionError()
        if not (not census.byte_progress.compare(body, bytes(wrong), fields)["relocation_qualified"]):
            raise AssertionError()
    for loc, label in [(JSON, "152"), (SEQ, "seq")]:
        raw, path = first[label, FRESH[loc][0]]

        def matches(data, name):
            return data == t.read(loc, 24) and name == t.read(t.rel[loc], len(path))

        if not (matches(raw, path)):
            raise AssertionError()
        if not (not matches(raw[:16]+bytes([raw[16]^1])+raw[17:], path)):
            raise AssertionError()
        if not (not matches(raw[:-1], path)):
            raise AssertionError()
        if not (not matches(raw, path[:-1]+b"x")):
            raise AssertionError()
        if not (not matches(raw, t.read(t.rel[loc]+1, len(path)))):
            raise AssertionError()
    print("rejected", len(found), "shifts, branch flips and pairs of redirects, two sets of Location mutants")


def fixed(t, root, checked):
    # The same read.rs check in a different consumer and data allocation.
    if not (rel32(t, 0x3752e4e) == 0x3d411c0 and rel32(t, 0x3d412f6) == 0x3d44b70):
        raise AssertionError()
    rows = []
    for label in ("152", "154"):
        objs = [census.Obj(p) for p in (root/"fixed"/label).glob("fixed_read.fixed_read.*.rcgu.o")]
        for a, token in ((0x3d411c0, "10FixedBytesKj20_"), (0x3d44b70, "12FixedVisitorKj20_")):
            body, fields, stats = checked[a]
            (o, fn), = [(o, f) for o in objs for f in o.funcs if token in f[0] and f[1] == body]
            if not ([(i, k, d) for i, k, s, d in fn[2]] == [
                (r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in fields]):
                raise AssertionError()
            rows.append((label, hex(a), digest(body), len(body),
                         stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]))
            locs = Counter()
            for x, k, sym, add in fn[2]:
                if k != 2:
                    continue
                loc = rel32(t, a+x)
                if loc in (0x7bc718, 0x6479948):
                    continue
                locs[loc] += 1
                idx, pos, _ = o.referent(sym, add+4)
                raw = o.bytes(idx)[pos:pos+24]
                kind, path, delta = o.relocs[idx][pos]
                if not (kind == 1):
                    raise AssertionError()
                sec, start, _ = o.referent(path, delta)
                size, line, col = struct.unpack("<QII", raw[8:])
                name = o.bytes(sec)[start:start+size]
                if not (name == t.read(t.rel[loc], size)):
                    raise AssertionError()
                target = t.read(loc, 24)
                if loc == 0x6479d30 and label == "154":
                    if not (line == 597 and target[16:20] == struct.pack("<I", 570)):
                        raise AssertionError()
                    if not (raw[:16] == target[:16] and raw[20:] == target[20:]):
                        raise AssertionError()
                else:
                    if not (raw == target):
                        raise AssertionError()
                rows.append((label, hex(a+x), hex(loc), raw.hex(), name.decode()))
            if not (locs == ({0x6479d30: 1, 0x6479da8: 2, 0x6479dc0: 2} if a == 0x3d411c0 else {})):
                raise AssertionError()
    return rows


def main():
    if not __debug__:
        raise RuntimeError("Assertions required")
    if not (len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    t = census.Target()
    print("node115", census.SHA)
    found = sites(t)
    reg = registry(set(found) | {PANIC, 0x3d411c0, 0x3d44b70})
    checked = {a: compare(t, w) for a, w in reg.items()}
    print("panic", hex(SLOT), hex(PANIC), hex(t.fde[PANIC]), digest(checked[PANIC][0]),
          checked[PANIC][2]["raw_equal_bytes"], checked[PANIC][2]["equal_non_relocation_bytes"])
    groups = Counter()
    print("start end location guard predicate branch_bytes lea call_bytes raw outside fields source_sha256")
    for a, (loc, x, gate, kind, n) in found.items():
        body, fields, stats = checked[a]
        offsets = {r["offset"]: r.get("kind", r.get("type")) for r in fields}
        if x not in offsets:
            if not (x+6 not in offsets and body[x-3:x+10] == t.read(a+x-3, 13)):
                raise AssertionError()
            print("linked", hex(a))
        else:
            if not (offsets[x] == 2 and offsets[x+6] == 9):
                raise AssertionError((hex(a), fields))
        if not (reg[a]["component"] == "foundation"):
            raise AssertionError()
        groups[loc, kind] += 1
        print(hex(a), hex(t.fde[a]), hex(loc), hex(gate), kind, t.read(gate, n).hex(),
              hex(a+x-3), t.read(a+x-3, 13).hex(), stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], len(fields), digest(body))
    print("guards", sorted((hex(l), k, n) for (l, k), n in groups.items()))
    first, second = [check_build(Path(p), t, found, checked) for p in sys.argv[1:]]
    if not (first == second):
        raise AssertionError()
    controls(t, found, checked, first)
    left, right = [fixed(t, Path(p), checked) for p in sys.argv[1:]]
    if not (left == right):
        raise AssertionError()
    for row in left:
        print("block", *row)
    for (label, a), (raw, path) in first.items():
        print("build", label, hex(a), raw.hex(), path.decode())
    for name, starts in [("all", list(found)), ("fresh", FRESH[JSON]+FRESH[SEQ])]:
        print(name, len(starts), "hashes", len({digest(checked[a][0]) for a in starts}),
              "bytes", sum(len(checked[a][0]) for a in starts),
              "raw", sum(checked[a][2]["raw_equal_bytes"] for a in starts),
              "outside", sum(checked[a][2]["equal_non_relocation_bytes"] for a in starts),
              "fields", sum(len(checked[a][1]) for a in starts))


if __name__ == "__main__":
    main()
