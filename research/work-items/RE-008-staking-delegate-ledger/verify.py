"""Static comparison of a real Rust method call across the staking crate boundary."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
P = Path("research/work-items")
link = runpy.run_path(str(P / "RE-008-staking-delegate-link/verify.py"))
batch = P / "RE-008-node115-staking-identity-batch-20"
base = runpy.run_path(str(batch / "verify.py"))["base"]
td, u, image, objlib, state, shared, v = (link[k] for k in ("td", "u", "image", "objlib", "state", "shared", "v"))
A, B = 0x2c68bb0, 0x3c34fd0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEARCH = {0x4557ad0: 492, 0x3903d90: 218, 0x4554cb0: 455,
          0x4555050: 509, 0x3900830: 218, 0x4556850: 509}
MEMCMP = 0x64dfb50
SLOT = 0x64e7e70
sha = link["sha"]


def function(o, name):
    row, = [f for f in o.funcs if f[0] == name]
    return row


def abi(folder):
    call, = [s.strip() for s in (folder/"token_low.ll").read_text().splitlines()
             if "call void @change_delegation(" in s]
    definition, = [s for path in sorted(folder.glob("p.p.*.ll")) for s in path.read_text().splitlines()
                   if s.startswith("define void @change_delegation(")]
    for line in call, definition:
        args = line.split("(", 1)[1].split(", ptr ")
        assert len(args) == 3 and "sret([112 x i8])" in args[0] and "readonly" in args[2]
        assert "readonly" not in args[1] and all("noalias" in a for a in args)
        assert re.findall(r"align (\d+)", line) == ["16", "8", "8"]
        assert re.findall(r"dereferenceable\((\d+)\)", line) == ["112", "784", "80"]
    obj = state.Obj(folder/"token_low.o")
    _, code, rels, *_ = function(obj, "token_delegate")
    x, k, sym, d = rels[1]
    assert (x, k, sym.name, sym["st_shndx"], d) == (302, 9, "change_delegation", "SHN_UNDEF", -4)
    controls = {}
    for name, n in (("folded", 718), ("ordered", 716), ("zero", 723), ("inclusive", 720)):
        alt = state.Obj(folder/(name+".o"))
        body = function(alt, "token_delegate")[1]
        assert len(body) == n and body != code
        changes = None
        if len(body) == len(code):
            changes = [i for i, pair in enumerate(zip(body, code)) if pair[0] != pair[1]]
            assert set(changes) - {i for off, *_ in rels for i in range(off, off+4)}
        controls[name] = dict(size=n, offsets=changes, sha256=sha(body))
    return dict(call=call, definition=definition, controls=controls,
                inputs={s: sha((folder/s).read_bytes()) for s in ("caller.rs", "ledger.rs")})


def ownership(folder, result, t, frames):
    # Change both signatures together. Byte equality does not identify ownership.
    other = folder/"byval"
    assert check(other/"joined.o", t, frames) == result
    definition, = [s for path in sorted(other.glob("p.p.*.ll")) for s in path.read_text().splitlines()
                   if s.startswith("define void @change_delegation(")]
    assert "dead_on_return" in definition and "dereferenceable(80)" in definition
    unit = state.Obj(folder/"unit/joined.o")
    caller = function(unit, "token_delegate")[1]
    ledger = function(unit, "change_delegation")[1]
    assert len(caller) == 723 and ledger == (batch/"bodies.bin").read_bytes()
    return dict(by_value_definition=definition, unit_variant_size=len(caller), unit_variant=sha(caller))


def drop_group(obj, t, frames, native, funcs):
    """Replay the earlier destructor and lookup plan on this same linked object."""
    old = P/"RE-008-staking-delegate-link"
    prior = json.loads((old/"records.json").read_bytes())
    assert prior["target"] == SHA
    raw = (old/"bodies.bin").read_bytes()
    records = prior["records"][1:]
    sizes = {int(r["start"], 16): int(r["end"], 16)-int(r["start"], 16) for r in records}
    assert sizes == {0x243c970: 207, 0x2c94f00: 842, 0x2c96c90: 209, 0x2ca2460: 226}
    unwind = {r[0]: r[1:] for r in u.object_frames(native, set(sizes.values()))}
    for a in (0x2c96c90, 0x2ca2460):
        fn, = [fn for fn in obj.funcs if len(fn[1]) == sizes[a]]
        funcs[a] = fn
    drop = funcs[0x2c94f00]
    ro = drop[2][0][2]["st_shndx"]
    table = link["tables"](t, obj, ro, drop[3])
    assert table.hex() == prior["placed_table"]
    details = []
    for row in records:
        a = int(row["start"], 16)
        n = sizes[a]
        name, code, rels, section, offset = funcs[a]
        text, _, cie, cfi, lsda = unwind[name]
        assert offset == 0 and n == t.fde[a]-a == len(code) == frames.get(a)["size"]
        assert code == text == raw[row["offset"]:row["offset"]+n]
        assert u.compare(frames.get(a), frames.read, cie, cfi, lsda) == 0
        assert (lsda or b"").hex() == row["lsda"]
        placed = bytearray(code)
        for (x, k, s, add), field in zip(rels, row["fields"], strict=True):
            assert (x, k, add) == (field["offset"], field["kind"], field["addend"])
            assert s["st_value"] == 0 and placed[x:x+4] == bytes(4)
            index = s["st_shndx"]
            dest = int(field["base"], 16)
            if index == "SHN_UNDEF":
                assert s.name == field["symbol"] and dest == link["EXTERNAL"][s.name]
            elif k == 2:
                assert a == 0x2c94f00 and index == ro and dest == 0x60b06c
            else:
                assert k == 4 and dest in (0x2c96c90, 0x2ca2460) and index == funcs[dest][3]
            struct.pack_into("<i", placed, x, dest+add-a-x)
            assert int.from_bytes(t.read(a+x, 4), "little", signed=True) == dest+add-a-x
        assert placed == t.read(a, n)
        details.append(dict(start=hex(a), symbol=name, source=sha(code), placed=sha(placed),
                            fields=row["fields"], cie=cie.hex(), cfi=cfi.hex(), lsda=row["lsda"]))
    return dict(drops_and_lookup=details, table_sha256=sha(table))


def combined(folder, t, frames):
    units = []
    for pattern, count in (("p.p.*", 9), ("node*", 6)):
        files = sorted((folder/"ldefault").glob("node115_error_drop."+pattern+".thin-lto-after-pm.bc"))
        assert len(files) == count
        for path in files:
            assert path.read_bytes() == (folder/"lcaller"/path.name).read_bytes()
            unit = path.name.removesuffix(".thin-lto-after-pm.bc") + ".o"
            if pattern == "node*" and "-cgu.2." in unit:
                last = folder/"lcaller"/unit
                assert len(function(state.Obj(folder/"ldefault"/unit), "token_delegate")[1]) == 718
            else:
                units.append(folder/"ldefault"/unit)
    subprocess.run(["ld", "-r", "-o", folder/"again.o", *units, last], check=True)
    data = (folder/"combined.o").read_bytes()
    assert data == (folder/"again.o").read_bytes()
    result = check(folder/"combined.o", t, frames, full=True)
    return dict(combined=sha(data), ledger=sha((folder/"ledger.rs").read_bytes()),
                caller=sha((folder/"multi.rs").read_bytes()), **result)


def check(path, t, frames, reverse=False, full=False):
    obj = state.Obj(path)
    native = objlib.Object(path.read_bytes())
    unwind = {r[0]: r[1:] for r in u.object_frames(native, {720, 2622, *SEARCH.values()})}
    rows = []
    gaps = {}
    funcs = {A: function(obj, "token_delegate"), B: function(obj, "change_delegation")}
    assert base.FUNCTIONS["change_delegation"][:2] == (B, B+2622)
    for a, n in {A: 720, B: 2622, **SEARCH}.items():
        name, body, fields, section, offset = funcs[a]
        assert offset == 0 and len(body) == n == t.fde[a] - a
        text, _, cie, cfi, lsda = unwind[name]
        frame = frames.get(a)
        assert text == body and frame["size"] == n and lsda is None
        extra = u.compare(frame, frames.read, cie, cfi, lsda)
        assert extra == (4 if a == B or (reverse and a == A) else 0)
        if a == A:
            plan = [(x, k, "change_delegation" if dst == SLOT else label, dst)
                    for x, k, label, dst, _ in td["FIELDS"]]
        elif a == B:
            plan = [r[:4] for r in base.FUNCTIONS[name][2]]
        else:
            assert len(fields) == (1 if n == 218 else 5)
            plan = [(x, 9, "memcmp", MEMCMP) for x, *_ in fields]
        ops = shared["instructions"](t, a)
        placed = bytearray(body)
        records = []
        for (x, k, sym, add), (off, kind, label, dest) in zip(fields, plan, strict=True):
            assert (x, k, add) == (off, kind, -4) and sym["st_value"] == 0
            assert placed[x:x+4] == bytes(4)
            index = sym["st_shndx"]
            if k == 4:
                if dest == 0x2c94f00:
                    label = "drop_in_place$LT$p..Error$GT$" if full else "UserError$GT$4drop7dispose"
                if full and dest == 0x243c970:
                    label = "3get17h"
                fn, = [f for f in obj.funcs if f[3] == index and f[4] == 0]
                assert label in fn[0] and sym.name in ("", fn[0]), (label,fn[0],sym.name)
                if dest in SEARCH or (full and a == A):
                    assert funcs.setdefault(dest, fn)[3] == index
                else:
                    h = shared["helper"](t, dest, fn)
                    assert not h["qualified"]
                    gaps[hex(dest)] = dict(symbol=fn[0], **h)
                symbol = fn[0]
            elif k == 2:
                assert sym.name == (".LCPI1_0" if full else label) and dest == 0x459058
                assert obj.bytes(index)[:8] == t.read(dest, 8) == struct.pack("<d", 31557600.)
                symbol = sym.name
            else:
                assert k == 9 and sym.name == label
                if dest == SLOT:
                    assert index == funcs[B][3] and sym.name == funcs[B][0]
                    assert t.rel[dest] == B and a+x == 0x2c68cde
                else:
                    assert index == "SHN_UNDEF"
                symbol = label
            ins, = [op for op in ops.values() if v.field(op) == a+x]
            assert v.destination(ins) == dest
            struct.pack_into("<i", placed, x, dest+add-a-x)
            records.append(dict(offset=x, kind=k, addend=add, symbol=symbol, va=hex(dest),
                                instruction=ins.bytes.hex()))
        target = t.read(a, n)
        assert placed == target and body != target
        for r in records:
            other = placed.copy()
            x = r["offset"]
            struct.pack_into("<i", other, x, int(r["va"], 16)+1-4-a-x)
            assert other != target
        if a in (A, B):
            packet = P/"RE-008-staking-token-delegate" if a == A else batch
            assert body == (packet/"bodies.bin").read_bytes()
        rows.append(dict(start=hex(a), end=hex(a+n), size=n, name=name, source=sha(body),
                         placed=sha(placed), raw=sum(x == y for x, y in zip(body, target)),
                         outside=n-4*len(records), fields=records, fde=hex(frame["fde"]),
                         cie=cie.hex(), cfi=cfi.hex(), extra_nops=extra))
    if full:
        extra = drop_group(obj, t, frames, native, funcs)
        assert len({fn[3] for fn in funcs.values()}) == 12 and len(gaps) == 8
        return dict(rows=rows, gaps=gaps, **extra)
    assert len({fn[3] for fn in funcs.values()}) == 8 and len(gaps) == 10
    return dict(rows=rows, gaps=gaps)


def reject(folder, t, frames):
    path = folder/"joined.o"
    data = path.read_bytes()
    with path.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text.token_delegate")["sh_offset"]
        ledger = elf.get_section_by_name(".text.change_delegation")["sh_offset"]
        rel = elf.get_section_by_name(".rela.text.token_delegate")
        assert rel["sh_entsize"] == 24
        at = rel["sh_offset"] + 24
        assert struct.unpack_from("<Q", data, at)[0] == 302
        redirect = data[at+24+12:at+24+16]
        assert redirect != data[at+12:at+16]
    changes = [(at+12, redirect)]
    for pos in (text, text+719, text+0x124, text+0x12c, ledger, ledger+2621,
                ledger+0x50, at, at+8, at+16):
        changes.append((pos, bytes([data[pos] ^ 1])))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        bad = Path(tmp)/"bad.o"
        for pos, value in changes:
            bad.write_bytes(data[:pos]+value+data[pos+len(value):])
            try:
                check(bad, t, frames)
            except AssertionError:
                continue
            raise AssertionError(hex(pos))
    return len(changes)


def measure(folder, t, frames):
    result = check(folder/"joined.o", t, frames)
    opposite = check(folder/"reverse.o", t, frames, True)
    assert opposite["rows"][0]["cfi"] == result["rows"][0]["cfi"] + "00000000"
    opposite["rows"][0].update(cfi=result["rows"][0]["cfi"], extra_nops=0)
    assert opposite == result
    data = abi(folder)
    assert "dead_on_return" not in data["definition"]
    assert (folder/"caller.rs").read_bytes() == (HERE/"caller.rs").read_bytes()
    return dict(target=SHA, joined=sha((folder/"joined.o").read_bytes()), **data, **ownership(folder, result, t, frames), **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folders", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    a, b = args.folders
    assert a.resolve() != b.resolve() and state.SHA == SHA
    assert sha((batch/"probe.rs").read_bytes()) == "c80755861cc238ad9ae13b684ffd5e8881a3db8de42f171ad431f9619543dca6"
    assert (a/"joined.o").read_bytes() == (b/"joined.o").read_bytes()
    t = state.Target()
    link["imports"](t)
    frames = u.Frames(image.read_target(image.NODE.read_bytes()))
    result = measure(a, t, frames)
    assert result == measure(b, t, frames)
    assert reject(a, t, frames) == 11
    full = combined(a/"full", t, frames)
    assert full == combined(b/"full", t, frames)
    assert [r["source"] for r in full["rows"]] == [r["source"] for r in result["rows"]]
    result["full"] = full
    print("15 ThinLTO units, 12 functions, 225 table cells, 8 unmatched ledger contracts")
    print("node115", SHA, "two builds agree, 11 damaged objects rejected")
    print("0x2c68cdc -> 0x64e7e70 -> 0x3c34fd0 change_delegation")
    for row in result["rows"]:
        print(row["start"], row["size"], "raw", row["raw"], "outside", row["outside"],
              "fields", len(row["fields"]), "extra_nops", row["extra_nops"], row["placed"])
    for key, val in result["controls"].items():
        print(key, val)
    obj = state.Obj(a/"joined.o")
    bodies = b"".join(function(obj, r["name"])[1] for r in result["rows"])
    assert len(bodies) == 5743
    if args.write:
        (HERE/"bodies.bin").write_bytes(bodies)
    assert bodies == (HERE/"bodies.bin").read_bytes()
    data = json.dumps(result, indent=2) + "\n"
    if args.write:
        (HERE/"records.json").write_text(data)
    assert (HERE/"records.json").read_text() == data
