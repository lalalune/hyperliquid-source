#!/usr/bin/env python3
"""Resolve the last two Entry fields from a real joint link and disjoint FDE families."""
import json
import re
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

assert __debug__
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from place import (COUNT, FRAMES, HEIGHT, LAST, NAMES, ROW, SHA, TX, disjoint, edges,
                   function, one, put, read, role, sha, target, word)


KINDS = ("put_height", "put_place")
LEN = {"entry": 1438, "prefix": 345, "key": 121}
INDEX = {}


def slot(s):
    return s.removeprefix(".text.")


def find(obj, text):
    return one((i, slot(s)) for i, (s, k, a) in obj[1].items()
               if text in s and k == 4 and a == -4)


def linked(folder):
    """Real ELF STT_FUNC addresses in the independent, never-executed sample."""
    with (folder / "app").open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        loc = text["sh_addr"]
        raw = text.data()
        return {s.name: (s["st_value"], raw[s["st_value"]-loc:s["st_value"]-loc+s["st_size"]])
                for s in elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                and loc <= s["st_value"] < loc + len(raw)}


def typed_link(folder, erased=False):
    src, leaf, branches = {}, {}, []
    positions = linked(folder)
    for name in KINDS:
        x = src[name] = function(folder, name)
        off, sym = find(x, "14or_insert_with")
        assert "5EntryAhj20_" in sym
        if not erased:
            assert ("7archive5Place" in sym) == (name == "put_place")
            if name == "put_height":
                assert re.search(r"5entryyB\w*_uE", sym)
        branch = positions[name]
        assert branch[1][off-1] == 232
        local = branch[0] + off + 4 + word(branch[1], off)
        assert local == positions[sym][0]
        branches.append((name, off, sym, local))
    if erased:
        assert len({p for _, _, _, p in branches}) == 1
        return branches
    assert len({p for _, _, _, p in branches}) == 2
    for name, off, sym, addr in branches:
        obj = src[sym] = function(folder, sym)
        for key in ("prefix", "key"):
            field, callee = find(obj, "hub_" + key)
            assert "5TableAhj20_u" in callee
            assert ("7archive5Place" in callee) == (name == "put_place")
            va = addr + field + 4 + word(positions[sym][1], field)
            assert va == positions[callee][0]
            leaf.setdefault(key, []).append(callee)

    # The distinct value types yield distinct Entry bodies but aliases of both
    # key helpers. Follow STT_FUNC section identity, not just mangled names.
    for key, names in leaf.items():
        assert len(set(names)) == 2
        assert len({positions[n][0] for n in names}) == 1
        hits = []
        for path in folder.glob("*.rcgu.o"):
            with path.open("rb") as f:
                obj = ELFFile(f)
                for s in obj.get_section_by_name(".symtab").iter_symbols():
                    if s.name in names and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                        assert s["st_value"] == 0
                        hits.append((path.name, obj.get_section(s["st_shndx"]).name))
        assert len(hits) == 2 and len(set(hits)) == 1
        source = function(folder, slot(hits[0][1]))
        assert len(source[0]) == LEN[key]
        for name in names:
            src[name] = source
    return positions, src, branches, leaf


def candidates(sample):
    """All exact-size #115 FDEs outside the writers. Exclude only true RELA bytes."""
    if not INDEX:
        for pc, pos in FRAMES.items():
            if HEIGHT <= pc < LAST:
                continue
            size = word(disjoint(pos+12, 4), 0)
            if size in LEN.values():
                INDEX.setdefault(size, []).append(pc)
    b, refs, fd, ls = sample
    mask = set()
    for off, (s, kind, add) in refs.items():
        assert kind in (2, 4, 9) and b[off:off+4] == bytes(4)
        mask.update(range(off, off+4))
    assert len(mask) == 4 * len(refs)
    result = []
    for p in INDEX[len(b)]:
        tf, tb = target(p)
        if any(x != b[i] and i not in mask for i, x in enumerate(tb)):
            continue
        if fd[:4] + fd[12:17] + fd[21:] != tf[:4] + tf[12:17] + tf[21:]:
            continue
        assert fd[16] == tf[16] == 4
        if disjoint(FRAMES[p]+17+word(tf, 17), len(ls)) != ls:
            continue
        result.append(p)
    return set(result)


def shifts(groups):
    """Every function in one linked pair must admit a common VA translation."""
    return set.intersection(*[{candidate - pos for candidate in hits} for pos, hits in groups])


def make_report(sample, at):
    b, refs, fd, ls = sample
    real_fd, real = target(at)
    f = FRAMES[at]
    ls_addr = f + 17 + word(real_fd, 17)
    assert fd[12:17] == real_fd[12:17] and fd[21:] == real_fd[21:]
    assert ls == disjoint(ls_addr, len(ls))
    return dict(address=hex(at), length=len(real), raw_equal=sum(x == y for x, y in zip(real, b)),
                outside_fields=len(b) - len(refs)*4, fields=len(refs),
                raw_sha256=sha(b), target_sha256=sha(real), fde=hex(f), lsda=hex(ls_addr),
                fde_source=fd.hex(), lsda_hex=ls.hex(), raw_bytes=b.hex())


def project(run):
    pos, src, branches, leaves = typed_link(run)
    anchor = edges(0x5b57860)
    roots = dict(zip(KINDS, [anchor[0x5b57909], anchor[0x5b57973]], strict=True))
    assert roots == {v: k for k, v in NAMES.items()}
    root_shift = one(shifts([(pos[s][0], {roots[s]}) for s in KINDS]))
    producer = (ROW / "bodies.bin").read_bytes()
    assert b"".join(src[s][0] for s in KINDS) == producer

    entry = {n: sym for n, _, sym, _ in branches}
    first, second = [src[entry[n]] for n in KINDS]
    assert first[0] == second[0] and first[3] == second[3]
    assert len(first[0]) == LEN["entry"]
    assert first[0] == (COUNT / "rebuilt.bin").read_bytes()[-LEN["entry"]:]
    seen = {name: candidates(src[sym]) for name, sym in entry.items()}
    assert seen["put_height"] == seen["put_place"] and len(seen["put_height"]) == 2
    choices = [(pos[s][0], seen[n]) for n, s in entry.items()]
    shift = one(shifts(choices))
    physical = {n: pos[sym][0] + shift for n, sym in entry.items()}
    # A collapsed symbol, one-byte skew, or an order reversal cannot satisfy
    # the same translation with two distinct target addresses.
    assert len(set(physical.values())) == 2
    assert not shifts([(choices[0][0] + 1, choices[0][1]), choices[1]])
    assert not shifts([(pos[entry[n]][0], {physical[m]}) for n, m in zip(KINDS, reversed(KINDS))])
    branches_info = []
    for n, off, s, local in branches:
        assert physical[n] == local + shift
        disp = physical[n] - (roots[n] + off + 4)
        branches_info.append(dict(name=n, symbol=s, field=off, linked_entry=hex(local),
                                  linked_writer=hex(pos[n][0]), target_entry=hex(physical[n]),
                                  target_writer=hex(roots[n]), bytes=struct.pack("<i", disp).hex()))

    key_hits = {tag: candidates(src[syms[0]]) for tag, syms in leaves.items()}
    assert all(len(s) == 2 for s in key_hits.values())
    key_shift = one(shifts([(pos[names[0]][0], key_hits[tag]) for tag, names in leaves.items()]))
    keys = {tag: pos[names[0]][0] + key_shift for tag, names in leaves.items()}
    for n, s in entry.items():
        for tag, syms in leaves.items():
            off, callee = find(src[s], "hub_" + tag)
            assert callee in syms
            p = physical[n]
            assert p+off+4+word(target(p)[1], off) == keys[tag]
    pk = leaves["key"][0]
    off, pfx = find(src[pk], "hub_prefix")
    assert pos[pk][0]+off+4+word(pos[pk][1], off) == pos[pfx][0]
    assert keys["key"]+off+4+word(target(keys["key"])[1], off) == keys["prefix"]

    meta = {}
    for n, sym in entry.items():
        meta[n] = make_report(src[sym], physical[n])
    for tag, syms in leaves.items():
        meta[tag] = make_report(src[syms[0]], keys[tag])
        meta[tag].update(symbols=syms, linked=hex(pos[syms[0]][0]))
    result = dict(branches=branches_info, helpers=meta,
                  matching_fdes={k: list(map(hex, sorted(v))) for k,v in {**seen, **key_hits}.items()},
                  counts={n: len(rows) for n, rows in INDEX.items()},
                  translation=dict(writers=hex(root_shift), entries=hex(shift), keys=hex(key_shift)))
    return result, src


def controls(path, base):
    info, original = base
    reverse, src = project(path / "reverse")
    assert info == reverse
    neg = typed_link(path / "erased", True)
    assert neg[0][3] == neg[1][3]
    for name in KINDS:
        assert original[name][0] == function(path / "erased", name)[0]
    print("reversed declarations preserve all three translations")
    print("erased V retains writer code but aliases both Entry calls at", hex(neg[0][3]))
    _, altered, branches, _ = typed_link(path / "threshold")
    for name, _, sym, _ in branches:
        assert altered[name][0] == original[name][0]
        changes = [(i, x, y) for i, (x, y) in enumerate(zip(original[sym][0], altered[sym][0], strict=True))
                   if x != y]
        assert changes == [(686, 0x88, 0x89)]
        assert not candidates(altered[sym])
        print(name, "threshold 5001 at +0x2ae rejects all entry FDEs")


def validate(report, src):
    # Read prior non-tracker bindings only *after* saving the new predictions.
    prior = json.loads((HERE.parent / "prediction.json").read_text())
    assert prior["target_sha256"] == SHA
    checks = []
    for edge in report["branches"]:
        n = edge["name"]
        pc = int(edge["target_writer"], 16)
        va = int(edge["target_entry"], 16)
        item = one(x for x in prior["stores"] if x["symbol"] == n)
        fields = {x["offset"]: x for x in item["fields"] if x["role"] != "entry"}
        obj, refs, fd, ls = src[n]
        result = bytearray(obj)
        assert len(fields) + 1 == len(refs)
        for off, (s, k, a) in sorted(refs.items()):
            assert obj[off:off+4] == bytes(4) and a == -4
            if off == edge["field"]:
                assert slot(s) == edge["symbol"] and k == 4
                result[off:off+4] = bytes.fromhex(edge["bytes"])
            else:
                label = "DB::write" if "8DBCommon" in s and "5write" in s else role(s)
                r = fields[off]
                assert (label, k, a) == (r["role"], r["kind"], r["addend"])
                struct.pack_into("<i", result, off, int(r["destination"], 16) + a - pc - off)
        tf = read(FRAMES[pc], len(fd))
        assert fd[:4] + fd[12:17] + fd[21:] == tf[:4] + tf[12:17] + tf[21:]
        assert ls == read(FRAMES[pc] + 17 + word(tf, 17), len(ls))
        actual = read(pc, len(result))
        assert result == actual
        other = one(int(r["target_entry"], 16) for r in report["branches"] if r["name"] != n)
        wrong = bytearray(result)
        struct.pack_into("<i", wrong, edge["field"], other - pc - edge["field"] - 4)
        differences = [hex(i) for i, (x, y) in enumerate(zip(wrong, actual)) if x != y]
        assert differences and va != other
        print(n, hex(pc), "->", hex(va), "field", hex(edge["field"]), edge["bytes"],
              "all", len(result), "equal", "wrong target differs at", differences)
        checks.append(dict(writer=n, length=len(result), fields=len(refs),
                           object_sha256=sha(obj), placed_sha256=sha(result), swapped=differences))
    return checks


def main(path):
    print("RE-009 #3910 Linux x86-64 #115", SHA)
    info, src = project(path / "typed")
    doc = dict(target_sha256=SHA, **info)
    put(path / "joint.json", doc)
    print("prediction", sha((path / "joint.json").read_bytes()))
    print("exact-length disjoint FDEs", info["counts"])
    print("non-relocation code and CFI/LSDA candidates", info["matching_fdes"])
    print("translations", info["translation"])
    controls(path, (info, src))
    checks = validate(info, src)
    put(path / "verified.json", dict(target_sha256=SHA, results=checks))
    print("all", sum(r["fields"] for r in checks), "writer relocation fields placed")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
