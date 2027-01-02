"""Check token wrapper depth in the #115 ValidatorL1VoteAction JSON reader."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-modify-aqav2-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v
VA = 0x1dfbbe0
CASES = [VA]
GOT = {**v.GOT, 0x64e08f8: 0x5c56b60}
CALLERS = [(0x2944ea0, 0x29450f2)]
EDGES = [
    0x1d75420, 0x1db9350, 0x1dbe700, 0x1d77620, 0x1d77cf0, 0x64df508, 0x1daeb80, 0x1db9350,
    0x64e08f8, 0x28917d0, 0x5cfa10, 0x1d75420, 0x1e3e180, 0x1e3e180, 0x1e3e180, 0x1e3e180,
    0x1d77620, 0x1dbe700, 0x1e3e180, 0x1dbe700, 0x24a58f0, 0x1dbe700, 0x2425740, 0x1dbe700,
    0x2425740, 0x1d77b70, 0x64df508, 0x1daeb80, 0x64df4a0, 0x1db40e0, 0x64df508, 0x64df508,
    0x6422918, 0x6420058, 0x2cf1300, 0x1d75420, 0x6422918, 0x6420058, 0x5d2a3e, 0x5d639d,
    0x5d63ac, 0x5d63ba, 0x5d63cc, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x6422918, 0x6420058,
    0x2cf1300, 0x6426590, 0x1d76fd0, 0x2cf8390, 0x6422918, 0x6420058, 0x5d639d, 0x5d63ac,
    0x5d2a3e, 0x5d63ba, 0x5d63cc, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x6422918, 0x6420058,
    0x64229e8, 0x64df520, 0x6424458, 0x64df848, 0x6424440, 0x64df848, 0x6424440, 0x64df520,
    0x6424458, 0x64df520, 0x64df4a0, 0x63f0a50, 0x1d9b0d0, 0x1d9b0d0, 0x1d9b0d0, 0x1d9b0d0,
    0x63f0a50, 0x64df4c0,
]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if not ((r["start"], r["end"]) == (VA, VA+4192)):
        raise AssertionError()
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    window = dict(id=WINDOW_PREFIX + f"{VA:x}", start=VA, end=r["end"],
        label="serde_json StrRead struct_variant for ValidatorL1VoteAction::ModifyAqav2 (0x1dfbbe0)",
        component="foundation", dependency="vendored-crates", target="node115",
        target_body_sha256=r["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=4192, body_sha256=r["source_body_sha256"]),
        source_kind="Rust state decoder with serde_json 1.0.154, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, one incoming call, CFI and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def data(t, obj, fmt, sym, dest, fn):
    if dest in (0x6420058, 0x64229e8, 0x6424458, 0x6424440, 0x4325c4, 0x43351a):
        return v.check_data(t, obj, fmt, sym, dest)
    j, at, _ = obj.referent(sym, 0)
    buf = obj.bytes(j)
    if dest == 0x5cfa10:
        if not (at == 0 and buf == bytes(20)):
            raise AssertionError()
        if not (sorted(obj.relocs[j]) == list(range(0, 20, 4))):
            raise AssertionError()
        for pos, (kind, target, addend) in sorted(obj.relocs[j].items()):
            if not (kind == 2 and target["st_shndx"] == fn[3] and target["st_value"] == fn[4]):
                raise AssertionError()
            delta = addend-pos
            raw = t.read(dest+pos, 4)
            if not (0 <= delta < len(fn[1]) and dest+v.i32(raw, 0) == VA+delta):
                raise AssertionError()
            print("switch", pos//4, raw.hex(), hex(VA+delta))
        return
    names = {0x5d2a3e: b"token", 0x5d639d: b"technicalStaker", 0x5d63ac: b"treasuryStaker",
             0x5d63ba: b"treasuryEvmAddress", 0x5d63cc: b"evmRebalanceContract"}
    if dest in names:
        expected = names[dest]
        if not (buf[at:at+len(expected)] == expected == t.read(dest, len(expected))):
            raise AssertionError()
        print("literal", hex(dest), at, expected)
        return
    if not (at == 0 and buf == t.read(dest, len(buf))):
        raise AssertionError()
    (pos, (k, symbol, add)), = obj.relocs[j].items()
    if not ((k, add) == (1, 0)):
        raise AssertionError()
    if dest == 0x6422918:
        text = b"struct variant ValidatorL1VoteAction::ModifyAqav2 with 5 elements"
        if not (pos == 0 and buf == struct.pack("<QQ", 0, len(text))):
            raise AssertionError()
        if not (obj.bytes(symbol["st_shndx"]) == text == t.read(t.rel[dest], len(text))):
            raise AssertionError()
    else:
        if not (dest == 0x6426590 and pos == 24 and len(buf) == 32 and t.rel[dest+24] == 0x292d0d0):
            raise AssertionError()
        if not ("ValidatorL1VoteAction" in symbol.name and "8Expected3fmt" in symbol.name):
            raise AssertionError()
        raw = t.read(0x292d0db, 7)
        if not (raw[1] == 0x8d and 0x292d0e2+v.i32(raw, 3) == 0x7db199):
            raise AssertionError()
        if not (t.read(0x7db199, 49) == b"struct variant ValidatorL1VoteAction::ModifyAqav2"):
            raise AssertionError()
        print("Expected", buf.hex(), hex(t.rel[dest+24]), raw.hex(), symbol.name)


def shared_error(t, refs):
    # Recheck the earlier linked witness for a helper with a different
    # inlining decision in the state probe.
    base = ROOT / "research/work-items"
    peer = base / "RE-002-node115-json-reader-error-copies-link"
    report = json.loads((peer / "linked-comparison.json").read_bytes())
    if not (report["target_sha256"] == v.SHA):
        raise AssertionError()
    a = 0x1d75420
    r, = [r for r in report["records"] if r["start"] == a]
    if not (r["end"] == t.fde[a] == a+102 and "peek_error" in r["source_symbol"]):
        raise AssertionError()
    b = (peer / "linked-code.bin").read_bytes()
    if not (v.sha(b) == report["linked_sha256"]):
        raise AssertionError()
    code = b[r["offset"]:r["offset"]+102]
    if not (code == t.read(a, 102) and v.sha(code) == r["sha256"]):
        raise AssertionError()
    for name, addr in [("epoch-default", 0x1f31850), ("firewall-entry", 0x1eb4400)]:
        p = base / ("RE-001-foundation-" + name) / "census.json"
        doc = json.loads(p.read_bytes())
        if not (doc["target_sha256"] == v.SHA):
            raise AssertionError()
        row, = doc["records"]
        if not (row["start"] == addr):
            raise AssertionError()
        calls = []
        for rel, binding in zip(row["relocations"], row["references"], strict=True):
            if binding["destination"] == a:
                x = addr + rel["offset"]
                if not ("peek_error" in binding["symbol"] and t.read(x-1, 1) == b"\xe8"):
                    raise AssertionError()
                if not (x+4+v.i32(t.read(x, 4), 0) == a):
                    raise AssertionError()
                calls.append(hex(x-1))
        if not (len(calls) == 7):
            raise AssertionError()
        print(name, "peek_error calls", calls)
    if not (len([f for f in refs if f["destination"] == a and "peek_error" in f["symbol"]]) == 3):
        raise AssertionError()
    print("shared peek_error", hex(a), r["id"], v.sha(code), "17 edges")


def main(first, second, before_a):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for caller, site in CALLERS:
        raw = t.read(site, 5)
        if not (caller <= site <= frames[caller]["end"]-5 and raw[0] == 0xe8):
            raise AssertionError()
        if not (site+5+v.i32(raw, 1) == VA):
            raise AssertionError()
        print(hex(caller), hex(site), raw.hex(), hex(VA))
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (r["r_info_type"] == 7 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
        r, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64df508]
        if not (r["r_info_type"] == 6 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy"):
            raise AssertionError()
    objs = s.units(first, second, 100, range(16))
    neg, = Path(before_a).glob("l100/alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.00.rcgu.o.rcgu.o")

    def select(o):
        f, = [f for f in o.funcs if f[0].startswith("_RINvXsc_") and all(w in f[0] for w in
              ("StrRead", "ValidatorL1VoteAction", "13VariantAccess14struct_variant", "visit_enums2_9___Visitor"))]
        return f

    obj = objs[0]
    fn, other = select(obj), select(v.state.Obj(neg))
    if not (fn[0] == other[0] and len(other[1]) == 4146):
        raise AssertionError()
    print("nested wrapper rejected", len(other[1]), v.sha(other[1]))
    body, rel = fn[1], s.fields(fn)
    if not (len(body) == 4192 and t.fde[VA] == frames[VA]["end"] == VA+4192):
        raise AssertionError()
    target = t.read(VA, len(body))
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"] and s.destinations(target, VA, fn) == EDGES):
        raise AssertionError()
    counts, errors, _ = v.state.operand_check(t, obj, fn, VA)
    if not (not errors and len(rel) == 82):
        raise AssertionError()
    print(hex(VA), fn[0], counts, stats)
    cfi, lsda = v.unwind(obj, fn, t, frames[VA])
    refs, bindings, helpers = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], EDGES, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        if not (bindings.setdefault(name, dest) == dest):
            raise AssertionError()
        resolved = dest
        if dest == 0x64df508:
            if not (k == 9 and name == "memcpy"):
                raise AssertionError()
            resolved = "memcpy"
        elif k == 9:
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in frames):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        elif dest not in frames:
            if not (k == 2):
                raise AssertionError()
            data(t, obj, objs[12], sym, dest, fn)
        elif name not in helpers:
            (j, f), = [(j, f) for j, o in objs.items() if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[dest]["end"]-dest
            ok = n == len(f[1]) and v.compare(f[1], t.read(dest, n), s.fields(f))["relocation_qualified"]
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(dest), helpers[name], v.sha(f[1]))
            if not ok:
                if not (n != len(f[1])):
                    raise AssertionError()
            if dest in (0x1d77620, 0x28917d0, 0x1e3e180, 0x24a58f0, 0x2425740, 0x1d9b0d0):
                if not (ok):
                    raise AssertionError()
        print(hex(x), k, add, hex(dest), hex(resolved) if isinstance(resolved, int) else resolved, name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    shared_error(t, refs)
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[len(body)]))

    def layout(b):
        return len(b) == len(body) and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b):
        return layout(b) and s.destinations(b, VA, fn) == EDGES

    same = sorted(p for p in t.bylen[len(body)] if layout(t.read(p, len(body))))
    if not (same == [VA]):
        raise AssertionError(same)
    for i, d in [(20, 0x2425740), (49, 0x6420058)]:
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, d-VA-x-4)
        if not (v.compare(body, bad, rel)["relocation_qualified"] and not matches(bad)):
            raise AssertionError()
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(VA+1, len(body))))):
        raise AssertionError()
    for i in range(len(body)*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", len(body)*8, "bit flips, shift, length +/-1 and two redirections")
    record = dict(start=VA, end=VA+len(body), frame=frames[VA], callers=CALLERS, symbol=fn[0], comparison=stats,
                  cfi=cfi, lsda=lsda, source_offset=0, relocations=rel, references=refs, helpers=helpers,
                  source_body_sha256=v.sha(body), target_body_sha256=v.sha(target))
    doc = dict(target_sha256=v.SHA, records=[record])
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:4])
