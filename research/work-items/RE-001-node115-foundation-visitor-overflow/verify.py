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
                assert start not in result and w["target"] == "node115"
                result[start] = w
    assert result.keys() == want
    return result


def compare(t, w):
    a = w["start"]
    end = t.fde[a]
    assert w["end"] == end
    native = t.read(a, end-a)
    s = w["source"]
    body = Path(s["path"]).read_bytes()
    if s["encoding"] == "hex":
        body = bytes.fromhex(body.decode())
    else:
        assert s["encoding"] == "binary"
    off = s.get("offset", 0)
    body = body[off:off+end-a]
    assert digest(native) == w["target_body_sha256"]
    assert digest(body) == s["body_sha256"] and len(body) == len(native)
    fields = w.get("relocations") or []
    if isinstance(fields, dict):
        doc = json.loads(Path(fields["path"]).read_text())
        for key in fields["pointer"]:
            doc = doc[key]
        fields = doc
    stats = census.byte_progress.compare(body, native, fields)
    assert stats["relocation_qualified"]
    return body, fields, stats


def rel32(t, field):
    return field + 4 + struct.unpack("<i", t.read(field, 4))[0]


def sites(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lane = sorted(a for a in t.fde if 0x372eed0 <= a < 0x377cfe0)
    assert len(lane) == 422 and t.rel[SLOT] == PANIC
    found = {}
    for a in lane:
        ops = list(md.disasm(t.read(a, t.fde[a]-a), a))
        assert ops[-1].address + ops[-1].size == t.fde[a]
        for i, op in enumerate(ops):
            if not any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in op.operands):
                continue
            loc = op.address + op.size + op.disp
            if loc not in PATHS:
                continue
            assert a not in found and op.bytes[:3] == b"\x48\x8d\x3d"
            call = ops[i+1]
            assert call.bytes[:2] == b"\xff\x15" and call.address == op.address + 7
            field = op.address + 3
            assert rel32(t, field) == loc and rel32(t, field+6) == SLOT
            j, = [k for k, ins in enumerate(ops) if ins.mnemonic == "je"
                  and ins.operands[0].imm == op.address]
            gate = ops[j-1]
            if loc == JSON:
                assert gate.op_str == "rax, rax" and gate.mnemonic == "test"
                assert ops[j-2].mnemonic == "jne" and ops[j-3].mnemonic == "cmp"
                assert ops[j-3].operands[1].imm == 0x3a
            elif gate.mnemonic == "test":
                assert ops[j-4].mnemonic == "inc"
                reg = ops[j-4].op_str
                assert gate.op_str == f"{reg}, {reg}" and ops[j-2].mnemonic == "je"
            else:
                assert gate.mnemonic == "cmp" and gate.op_str == "r14, -1"
            found[a] = loc, field-a, gate.address, gate.mnemonic, gate.size+ops[j].size
    assert Counter(r[0] for r in found.values()) == {JSON: 49, SEQ: 36}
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
                assert sym.name not in extern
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
                    assert [r-pos for r in data.relocs[idx] if pos <= r < pos+24] == [0]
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
                assert obj == [(r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in fields]
                callee, = [s.name for i, k, s, d in fn[2] if i == x+6 and k == 9]
                assert callee.endswith("panic_const_add_overflow")
                options.add((raw, path))
            (raw, path), = options
            assert t.rel[loc] == PATHS[loc] and t.read(PATHS[loc], len(path)) == path
            target = t.read(loc, 24)
            if label == "154":
                assert raw[:16] == target[:16] and raw[20:] == target[20:]
                assert struct.unpack("<I", raw[16:20])[0] == 597
                assert raw != target
            else:
                assert raw == target and raw[:8] == bytes(8)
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
        assert resolves(native, a, x, loc)
        assert not resolves(native, a+1, x, loc)
        for i in (x, x+6):
            wrong = bytearray(native)
            wrong[i] ^= 1
            assert not resolves(wrong, a, x, loc)
            masked = any(r["offset"] == i for r in fields)
            assert census.byte_progress.compare(body, bytes(wrong), fields)["relocation_qualified"] == masked
        wrong = bytearray(native)
        wrong[gate-a+n-5] ^= 1  # near JE -> JNE
        assert native[gate-a+n-6:gate-a+n-4] == b"\x0f\x84"
        assert not census.byte_progress.compare(body, bytes(wrong), fields)["relocation_qualified"]
    for loc, label in [(JSON, "152"), (SEQ, "seq")]:
        raw, path = first[label, FRESH[loc][0]]

        def matches(data, name):
            return data == t.read(loc, 24) and name == t.read(t.rel[loc], len(path))

        assert matches(raw, path)
        assert not matches(raw[:16]+bytes([raw[16]^1])+raw[17:], path)
        assert not matches(raw[:-1], path)
        assert not matches(raw, path[:-1]+b"x")
        assert not matches(raw, t.read(t.rel[loc]+1, len(path)))
    print("rejected", len(found), "shifts, branch flips and pairs of redirects, two sets of Location mutants")


def fixed(t, root, checked):
    # The same read.rs check in a different consumer and data allocation.
    assert rel32(t, 0x3752e4e) == 0x3d411c0 and rel32(t, 0x3d412f6) == 0x3d44b70
    rows = []
    for label in ("152", "154"):
        objs = [census.Obj(p) for p in (root/"fixed"/label).glob("fixed_read.fixed_read.*.rcgu.o")]
        for a, token in ((0x3d411c0, "10FixedBytesKj20_"), (0x3d44b70, "12FixedVisitorKj20_")):
            body, fields, stats = checked[a]
            (o, fn), = [(o, f) for o in objs for f in o.funcs if token in f[0] and f[1] == body]
            assert [(i, k, d) for i, k, s, d in fn[2]] == [
                (r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in fields]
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
                assert kind == 1
                sec, start, _ = o.referent(path, delta)
                size, line, col = struct.unpack("<QII", raw[8:])
                name = o.bytes(sec)[start:start+size]
                assert name == t.read(t.rel[loc], size)
                target = t.read(loc, 24)
                if loc == 0x6479d30 and label == "154":
                    assert line == 597 and target[16:20] == struct.pack("<I", 570)
                    assert raw[:16] == target[:16] and raw[20:] == target[20:]
                else:
                    assert raw == target
                rows.append((label, hex(a+x), hex(loc), raw.hex(), name.decode()))
            assert locs == ({0x6479d30: 1, 0x6479da8: 2, 0x6479dc0: 2} if a == 0x3d411c0 else {})
    return rows


EXPECTED_OFFLINE_LOG_SHA256 = '4469999d8bbbc643a233c955ae7d60b620be65ed94acad5ecf996baa444f9dde'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__:
        raise RuntimeError("Assertions required")
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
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
            assert x+6 not in offsets and body[x-3:x+10] == t.read(a+x-3, 13)
            print("linked", hex(a))
        else:
            assert offsets[x] == 2 and offsets[x+6] == 9, (hex(a), fields)
        assert reg[a]["component"] == "foundation"
        groups[loc, kind] += 1
        print(hex(a), hex(t.fde[a]), hex(loc), hex(gate), kind, t.read(gate, n).hex(),
              hex(a+x-3), t.read(a+x-3, 13).hex(), stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], len(fields), digest(body))
    print("guards", sorted((hex(l), k, n) for (l, k), n in groups.items()))
    first, second = [check_build(Path(p), t, found, checked) for p in sys.argv[1:]]
    assert first == second
    controls(t, found, checked, first)
    left, right = [fixed(t, Path(p), checked) for p in sys.argv[1:]]
    assert left == right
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
