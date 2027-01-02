"""RE-001 #3906. Discriminate enum models under the #115 Content map reader."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-content-text-entries")
import compare as prior

c = prior.census
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-content-hint-entry-"
CALLER, SITE, ROOT = 0x37275c0, 0x372767d, 0x3b71f80
KEY, ENUM, VISIT, SEED = 0x3b52830, 0x3977b10, 0x445faa0, 0x394be00
STR, BYTES = 0x44623c0, 0x4461d50
ROOT_EDGES = [KEY, prior.FREE, KEY, ENUM, prior.DROP, prior.FREE, prior.LOC,
              prior.OVERFLOW, prior.FREE, prior.RESUME, prior.FREE, prior.DROP,
              prior.PANIC, prior.DROP, prior.DROP, prior.RESUME, prior.PANIC]


def checked(t, addr, pair):
    obj, fn = pair
    name, src, fields, _, _ = fn
    dst = t.read(addr, t.fde[addr]-addr)
    rels = c.rows_for(fn)
    for r in rels:
        del r["symbol"]
    if not (len(src) == len(dst)):
        raise AssertionError()
    score = c.byte_progress.compare(src, dst, rels)
    if not (score["relocation_qualified"] and not c.operand_check(t, obj, fn, addr)[1]):
        raise AssertionError()
    dests = prior.resolve(addr, dst, rels)
    names = [s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
             for _, _, s, _ in fields]
    print(hex(addr), len(src), score["raw_equal_bytes"], score["equal_non_relocation_bytes"])
    return dict(start=addr, end=t.fde[addr], symbol=c.demangle([name])[0], mangled=name,
                target=dst.hex(), source=src.hex(), relocations=rels, destinations=dests,
                names=names, source_body_sha256=prior.digest(src),
                target_body_sha256=prior.digest(dst), **score)


def child(funcs, row, dest):
    symbol, = {n for a, n in zip(row["destinations"], row["names"], strict=True) if a == dest}
    pair, = funcs[symbol]
    return pair


def dispatch(t, addr, pair, base, count):
    obj, fn = pair
    indices = set()
    target = t.read(addr, len(fn[1]))
    dests = prior.resolve(addr, target, c.rows_for(fn))
    for (_, kind, sym, add), dest in zip(fn[2], dests, strict=True):
        if kind == 2 and not sym.name and obj.sections[sym["st_shndx"]].name.startswith(".rodata."):
            if not (dest-add-4 == base):
                raise AssertionError()
            indices.add(sym["st_shndx"])
    index, = indices
    raw = bytearray(obj.bytes(index))
    if not (raw == bytes(count*4) and len(obj.relocs[index]) == count):
        raise AssertionError()
    for pos, (kind, sym, add) in obj.relocs[index].items():
        if not (pos % 4 == 0 and kind == 2 and sym["st_shndx"] == fn[3]):
            raise AssertionError()
        struct.pack_into("<i", raw, pos, addr+add-base-pos)
    if not (raw == t.read(base, len(raw))):
        raise AssertionError()
    print("placed jump table", hex(addr), hex(base), len(raw), raw.hex())
    return dict(function=addr, start=base, placed=raw.hex())


def table(t, pair):
    obj, fn = pair
    names = obj.referent(fn[2][1][2], 0)[0]
    labels = []
    if not (len(obj.bytes(names)) == 112):
        raise AssertionError()
    for pos in range(0, 112, 16):
        kind, sym, add = obj.relocs[names][pos]
        if not (kind == 1):
            raise AssertionError()
        j, off, _ = obj.referent(sym, add)
        va = 0x648b458+pos
        n, = struct.unpack_from("<Q", obj.bytes(names), pos+8)
        if not (t.read(va+8, 8) == struct.pack("<Q", n)):
            raise AssertionError()
        text = obj.bytes(j)[off:off+n]
        if not (text == t.read(t.rel[va], n)):
            raise AssertionError()
        labels.append(text.decode())
    if not (labels == "dateTime date string shortString hlPerp uInt uDecimal".split()):
        raise AssertionError()
    print("HintKind", labels)
    return labels


def inspect(t, frames, path):
    funcs = prior.index(prior.objects(path, 4))
    alt = prior.index(prior.objects(Path(str(path)+"-hint"), 4))
    both = prior.index(prior.objects(Path(str(path)+"-both"), 4))
    entry = prior.entry(both, prior.MP, "kind::HintKind")
    obj, fn = entry
    row = checked(t, ROOT, entry)
    if not (row["destinations"] == ROOT_EDGES):
        raise AssertionError()
    src = fn[1]
    target = bytes.fromhex(row["target"])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = t.read(CALLER, t.fde[CALLER]-CALLER)
    call, = [i for i in md.disasm(body, CALLER) if i.address == SITE]
    if not (call.bytes == b"\xe8"+struct.pack("<i", ROOT-SITE-5)):
        raise AssertionError()
    row.update(source_offset=0, caller=frames[CALLER], site=SITE, call=call.bytes.hex(), frame=frames[ROOT],
               unwind=prior.unwind(t, frames[ROOT], obj, fn))
    for (off, kind, sym, add), dest, name in zip(fn[2], ROOT_EDGES, row["names"], strict=True):
        if not (add == -4 and src[off:off+4] == bytes(4)):
            raise AssertionError()
        if dest in prior.GOT:
            va, role = prior.GOT[dest]
            if not (kind == 9 and t.rel[dest] == va in t.fde and role in name):
                raise AssertionError()
        elif dest == prior.LOC:
            if not (kind == 2 and t.read(dest, 24) == t.read(0x642c0d0, 24)):
                raise AssertionError()
            if not (t.read(t.rel[dest], 61) == t.read(t.rel[0x642c0d0], 61)):
                raise AssertionError()
            prior.oracle.data(t, obj, sym, 0x642c0d0)
        else:
            if not (kind == 4 and (dest in t.fde or (dest == prior.RESUME and name == "_Unwind_Resume"))):
                raise AssertionError()

    def equal(candidate):
        return (len(candidate) == len(src)
                and c.byte_progress.compare(src, candidate, row["relocations"])["relocation_qualified"]
                and prior.resolve(ROOT, candidate, row["relocations"]) == ROOT_EDGES)

    if not (equal(target)):
        raise AssertionError()
    for bad in (target[:-1], target+b"\0", t.read(ROOT-1, len(src)), t.read(ROOT+1, len(src))):
        if not (not equal(bad)):
            raise AssertionError()
    for i in range(len(src)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not equal(bytes(bad))):
            raise AssertionError()
    # Bind the matched HintKind root to its actual value specialization.
    exact_enum = checked(t, ENUM, child(both, row, ENUM))
    shorter = child(both, exact_enum, VISIT)[1]
    short_key = child(both, row, KEY)[1]
    if not ((len(shorter[1]), len(short_key[1])) == (754, 771)):
        raise AssertionError()
    control = checked(t, ROOT, prior.entry(funcs, prior.MP, prior.ENUM))
    if not (control["source"] == row["source"] and control["destinations"] == ROOT_EDGES):
        raise AssertionError()
    key = checked(t, KEY, child(funcs, control, KEY))
    drop = checked(t, prior.DROP, child(both, row, prior.DROP))
    if not (key["destinations"].count(0x398c430) == 3):
        raise AssertionError()
    gap = child(funcs, control, ENUM)[1]
    if not (len(gap[1]) == 2489):
        raise AssertionError()
    hint = prior.entry(alt, prior.MP, "kind::HintKind")
    if not (len(hint[1][1]) == 453):
        raise AssertionError()
    # The second build has a shorter map reader. Bind its own enum call by symbol.
    enum_name, = [s.name for _, _, s, _ in hint[1][2] if "deserialize_enum" in s.name]
    enum_pair, = alt[enum_name]
    enum = checked(t, ENUM, enum_pair)
    if not ("kind::HintKind" in enum["symbol"]):
        raise AssertionError()
    if not (exact_enum["source"] == enum["source"] and exact_enum["destinations"] == enum["destinations"]):
        raise AssertionError()
    visitor = checked(t, VISIT, child(alt, enum, VISIT))
    seed = checked(t, SEED, child(alt, visitor, SEED))
    string = child(alt, seed, STR)
    text = checked(t, STR, string)
    if not (text["destinations"] == [0x7cef84, 0x648b458, 0x2f7fef0]):
        raise AssertionError()
    byte = checked(t, BYTES, child(alt, seed, BYTES))
    scalar_pair, = [pair for name, group in alt.items() for pair in group
                    if "deserialize_enum" in name and "ReferenceOracleScalar" in name
                    and len(pair[1][1]) == 1072]
    scalar = checked(t, ENUM, scalar_pair)
    if not (scalar["source"] == enum["source"] and scalar["destinations"] == enum["destinations"]):
        raise AssertionError()
    wrong = child(alt, scalar, VISIT)[1]
    if not (len(wrong[1]) == 341):
        raise AssertionError()
    print("scalar enum gap, hint root gap, scalar visitor gap", len(gap[1]), len(hint[1][1]), len(wrong[1]))
    row["jump_tables"] = [
        dispatch(t, VISIT, child(alt, enum, VISIT), 0x7cebf4, 8),
        dispatch(t, SEED, child(alt, visitor, SEED), 0x7a2ba4, 29),
        dispatch(t, BYTES, child(alt, seed, BYTES), 0x7cef24, 8),
        dispatch(t, STR, string, 0x7cef84, 8),
    ]
    row.update(helpers=[key, drop, enum, visitor, seed, text, byte], labels=table(t, string),
               primary_enum=exact_enum, scalar_root=control, scalar_control=scalar, extent_misses=[
                   dict(symbol=k, target=a, raw=b.hex(), length=len(b), target_length=t.fde[a]-a)
                   for (k, b, *_), a in [(short_key, KEY), (shorter, VISIT), (gap, ENUM), (hint[1], ROOT), (wrong, VISIT)]])
    return src, row


def build_delta(records, bodies_sha, census_sha):
    row, = records
    blob, doc = (str(HERE/f) for f in ("bodies.bin", "census.json"))
    if not (row["start"] == ROOT and row["end"] == ROOT+542):
        raise AssertionError()
    w = dict(id=WINDOW_PREFIX+"3b71f80", component="foundation", dependency="vendored-crates",
             target="node115", start=ROOT, end=row["end"], evidence=doc,
             label="serde MapDeserializer::next_entry_seed, nested text key and HintKind (layout model)",
             target_body_sha256=row["target_body_sha256"],
             source=dict(path=blob, encoding="binary", offset=0, length=542, body_sha256=row["source_body_sha256"]),
             source_kind="serde 1.0.229 with rmp-serde 1.3.0, rustc 1.95.0 ThinLTO",
             boundary_basis="Complete FDE and compiled function with caller, CFI and LSDA checks",
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={blob: bodies_sha, doc: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (__debug__ and len({x.resolve() for x in args.dirs}) == 2):
        raise AssertionError()
    t = c.Target()
    if not (prior.digest(t.raw) == SHA and prior.rebuild.Target().plt_import(prior.RESUME) == "_Unwind_Resume"):
        raise AssertionError()
    frames = {f["start"]: f for f in prior.eh_frame_records(t.raw)[1] if f["start"] in [ROOT, CALLER]}
    print("node #115", SHA)
    src, row = inspect(t, frames, args.dirs[0])
    if not (inspect(t, frames, args.dirs[1]) == (src, row)):
        raise AssertionError()
    doc = json.dumps(dict(target_sha256=SHA, records=[row]), indent=2).encode()+b"\n"
    for name, raw in (("bodies.bin", src), ("census.json", doc)):
        if args.write:
            (HERE/name).write_bytes(raw)
        if not ((HERE/name).read_bytes() == raw):
            raise AssertionError()
        print(name, prior.digest(raw))
