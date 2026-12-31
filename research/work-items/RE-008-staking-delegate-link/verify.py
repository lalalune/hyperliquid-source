"""Bind the five linked functions and their references independently of section order."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
P = Path("research/work-items")
td = runpy.run_path(str(P / "RE-008-staking-token-delegate/verify.py"))
drops = runpy.run_path(str(P / "RE-001-i3925-vaults-error-drop/verify.py"))
u, image, objlib = (drops[k] for k in ("u", "d", "objlib"))
state, shared, v = (td[k] for k in ("state", "shared", "v"))
ROOT, LOOKUP, DROP, IO, INNER = 0x2c68bb0, 0x243c970, 0x2c94f00, 0x2c96c90, 0x2ca2460
RO = 0x60b06c
SPECS = {
    ROOT: ("token_delegate", 720, 7), LOOKUP: ("3get17h", 207, 1),
    DROP: ("node115_error_drop..Error", 842, 16),
    IO: ("std..io..error..Error", 209, 5), INNER: ("node115_error_drop..tm..T", 226, 4),
}
EXTERNAL = {"_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": 0x63f0a50, "memcmp": 0x64dfb50,
            **{label: dst for _, k, label, dst, _ in td["FIELDS"] if k == 9}}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def imports(t):
    with image.NODE.open("rb") as stream:
        elf = ELFFile(stream)
        for name, slot, kind, symbol in [
            (".rela.dyn", EXTERNAL["memcmp"], 6, "memcmp"),
            (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")
        ]:
            section = elf.get_section_by_name(name)
            r, = [r for r in section.iter_relocations() if r["r_offset"] == slot]
            assert r["r_info_type"] == kind and r["r_addend"] == 0
            assert elf.get_section(section["sh_link"]).get_symbol(r["r_info_sym"]).name == symbol
    assert t.read(0x63f0a50, 6) == b"\xff\x25" + struct.pack("<i", 0x64ee178 - 0x63f0a56)
    assert t.rel[EXTERNAL["_rjem_sdallocx"]] == 0x635de30
    assert t.rel[0x64efa28] == 0x5cad7b0
    for _, kind, _, slot, dst in td["FIELDS"]:
        if kind == 9:
            assert t.rel[slot] == dst
    for start, site in ((0x2c060b0, 0x2c063da), (0x2385470, 0x23854b0)):
        op = shared["instructions"](t, start)[site]
        assert op.bytes[0] == 232 and v.destination(op) == ROOT


def guard_path(t):
    """Check the caller's actual tag against the second table's last index."""
    caller = shared["instructions"](t, ROOT)
    drop = shared["instructions"](t, DROP)
    store = caller[ROOT + 0x1a]
    assert store.mnemonic == "mov" and store.op_str == "word ptr [rsp + 0x20], 0x10a"
    tag = int.from_bytes(store.bytes[-2:], "little")
    assert caller[ROOT + 0x35].op_str == "rdi, [rsp + 0x20]"
    assert v.destination(caller[ROOT + 0x3a]) == DROP
    assert drop[DROP + 5].op_str == "eax, word ptr [rdi]"
    assert drop[DROP + 8].op_str == "eax, 0xef"
    assert drop[DROP + 13].mnemonic == "jg" and drop[DROP + 13].op_str == hex(DROP + 59)
    assert drop[DROP + 59].op_str == "eax, 0x15f" and drop[DROP + 64].mnemonic == "jg"
    assert 0xef < tag <= 0x15f
    assert drop[DROP + 66].op_str == "eax, 0xffffff10"
    assert drop[DROP + 71].op_str == "eax, 0x19" and drop[DROP + 74].mnemonic == "ja"
    finish = DROP + 0x1ba
    assert drop[DROP + 74].op_str == hex(finish)
    assert t.read(finish, 6).hex() == "5b415e415fc3"
    start = v.destination(drop[DROP + 80])
    assert start == RO + 624 and t.read(DROP + 87, 9).hex() == "486304814801c8ffe0"
    index = (tag + 0xffffff10) & 0xffffffff
    assert index == 26
    # A one-smaller tag enters the final cell. An inclusive upper bound
    # would read the following subtable's first word relative to the wrong base.
    for j, target in ((25, DROP + 0xd9), (26, DROP + 0x152)):
        delta, = struct.unpack("<i", t.read(start + 4*j, 4))
        assert start + delta == target != finish
    return dict(tag=tag, index=index, last_index=25, exit=hex(finish))


def tables(t, o, section, code):
    assert o.bytes(section) == bytes(900)
    fields = o.relocs[section]
    assert set(fields) == set(range(0, 900, 4))
    ops = shared["instructions"](t, DROP)
    placed = bytearray()
    for x in range(0, 900, 4):
        k, s, add = fields[x]
        assert (k, s["st_shndx"], s["st_value"]) == (2, code, 0)
        delta = DROP + add - (RO + x)
        base = max(i for i in (0, 624, 728, 872) if i <= x)
        assert RO + base + delta in ops
        placed.extend(struct.pack("<i", delta))
    assert placed == t.read(RO, 900)
    assert placed != t.read(RO + 4, 900)
    return bytes(placed)


def units(folder, frames):
    default = sorted((folder / "default").glob("node115_error_drop.node*.thin-lto-after-pm.bc"))
    assert len(default) == 7
    selected = []
    controls = {}
    for i, path in enumerate(default):
        assert f"-cgu.{i}." in path.name
        second = folder / "caller" / path.name
        assert path.read_bytes() == second.read_bytes()
        name = path.name.removesuffix(".thin-lto-after-pm.bc") + ".o"
        selected.append(folder / ("caller" if i == 2 else "default") / name)
        if i in (0, 2, 5):
            other = folder / ("default" if i == 2 else "caller") / name
            a = {0: DROP, 2: ROOT, 5: LOOKUP}[i]
            body, = [b for s, b, *_ in state.Obj(other).funcs if SPECS[a][0] in s]
            assert len(body) == {0: 901, 2: 718, 5: 207}[i]
            controls[hex(a)] = dict(extent=len(body), sha256=sha(body))
            if i == 5:
                direct, = [b for s, b, *_ in state.Obj(selected[-1]).funcs if SPECS[a][0] in s]
                assert [j for j, pair in enumerate(zip(body, direct, strict=True))
                        if pair[0] != pair[1]] == [132, 133, 135]
    # Same objects in ascending unit order. Isolate padding from code generation.
    alt = folder / "ascending.o"
    subprocess.run(["ld", "-r", "-o", alt, *selected], check=True)
    original = objlib.Object(alt.read_bytes())
    symbol, code, _, cie, cfi, lsda = next(
        row for row in u.object_frames(original, {720}) if row[0] == "token_delegate")
    assert u.compare(frames.get(ROOT), frames.read, cie, cfi, lsda) == 4
    assert code == (P / "RE-008-staking-token-delegate/bodies.bin").read_bytes()
    controls["ascending"] = dict(caller_sha256=sha(code), cfi=cfi.hex(), extra_nops=4)
    selected.append(selected.pop(2))  # dependencies before staking, as in build.sh
    subprocess.run(["ld", "-r", "-o", folder / "relink.o", *selected], check=True)
    assert (folder / "relink.o").read_bytes() == (folder / "group.o").read_bytes()
    return controls


def corruptions(folder, t, frames, controls):
    """Replay deliberately damaged copies of the Rust object, never executed."""
    data = (folder / "group.o").read_bytes()
    with (folder / "group.o").open("rb") as f:
        elf = ELFFile(f)
        code = elf.get_section_by_name(".text.token_delegate")["sh_offset"]
        call = elf.get_section_by_name(".rela.text.token_delegate")
        assert call["sh_entsize"] == 24
        offsets = {r["r_offset"]: call["sh_offset"] + 24*i for i, r in enumerate(call.iter_relocations())}
        table, = [s for s in elf.iter_sections() if s.name.startswith(".rela.rodata.") and s["sh_size"] == 225*24]
        literal = elf.get_section_by_name(".rodata.cst8")["sh_offset"]
        lsda, = [s for s in elf.iter_sections() if s.name.startswith(".gcc_except_table.") and s["sh_size"] == 40]
        # Swap the two direct-call symbol indices, leaving PLT32 and -4 intact.
        outer, lookup = offsets[59]+12, offsets[514]+12
        assert data[outer:outer+4] != data[lookup:lookup+4]
        changes = [(outer, data[lookup:lookup+4]), (lookup, data[outer:outer+4])]
        for pos in [code, code+719, literal, offsets[59]+16, offsets[514]+8, lsda["sh_offset"],
                    *(table["sh_offset"] + 24*i + 16 for i in (0, 155, 156, 181, 182, 217, 218, 224))]:
            changes.append((pos, bytes([data[pos] ^ 1])))
    import tempfile
    with tempfile.TemporaryDirectory(dir=folder) as work:
        obj = Path(work) / "mutant.o"
        for pos, replacement in changes:
            obj.write_bytes(data[:pos] + replacement + data[pos+len(replacement):])
            try:
                compare(obj, t, frames, controls)
            except ValueError as exc:
                assert str(exc) == "LSDA" and pos == lsda["sh_offset"]
                continue
            except AssertionError:
                continue
            raise AssertionError(f"undetected input mutation at {pos:#x}")
    return len(changes)


def compare(path, t, frames, controls):
    obj = state.Obj(path)
    raw = objlib.Object(path.read_bytes())
    unwind = {r[0]: r[1:] for r in u.object_frames(raw, {n for _, n, _ in SPECS.values()})}
    funcs = {}
    for a, (hint, n, count) in SPECS.items():
        fn, = [f for f in obj.funcs if hint in f[0]]
        assert fn[4] == 0 and len(fn[1]) == n == t.fde[a] - a and len(fn[2]) == count
        funcs[a] = fn
    sections = {f[3]: a for a, f in funcs.items()}
    ro = funcs[DROP][2][0][2]["st_shndx"]
    table = tables(t, obj, ro, funcs[DROP][3])
    rows, bodies = [], b""
    for a, (name, body, fields, sec, _) in funcs.items():
        target = t.read(a, len(body))
        frame = frames.get(a)
        text, _, cie, cfi, lsda = unwind[name]
        assert body == text and frame["size"] == len(text)
        assert u.compare(frame, frames.read, cie, cfi, lsda) == 0
        ops = shared["instructions"](t, a)
        placed = bytearray(body)
        rels = []
        for x, k, s, add in fields:
            index = s["st_shndx"]
            assert s["st_value"] == 0 and placed[x:x+4] == bytes(4)
            if index == "SHN_UNDEF":
                base = EXTERNAL[s.name]
                assert k == (4 if s.name == "_Unwind_Resume" else 9)
            elif index in sections:
                base = sections[index]
                assert k == 4
                if a == ROOT:
                    assert base == {0x3b: DROP, 0x202: LOOKUP}[x] and s.name == funcs[base][0]
                else:
                    assert a == DROP and base == (IO if x in (309, 390, 453) else INNER)
            elif index == ro:
                assert k == 2 and a == DROP and add + 4 == {32: 0, 83: 624, 367: 872, 429: 728}[x]
                base = RO
            else:
                assert (a, x, k) == (ROOT, 652, 2)
                base = 0x459058
                assert obj.bytes(index)[:8] == t.read(base, 8) == struct.pack("<d", 31557600.)
            assert index == ro or add == -4
            op, = [q for q in ops.values() if v.field(q) == a + x]
            assert v.destination(op) == base + add + 4
            struct.pack_into("<i", placed, x, base + add - a - x)
            rels.append(dict(offset=x, kind=k, addend=add, base=hex(base), symbol=s.name,
                             instruction=op.bytes.hex()))
        assert placed == target and body != target and placed[:-1] != target
        if a == ROOT:
            assert sha(body) == controls["ascending"]["caller_sha256"]
        for r in rels:
            x = r["offset"]
            wrong = placed.copy()
            struct.pack_into("<i", wrong, x, int(r["base"], 16) + 1 + r["addend"] - a - x)
            assert wrong != target
        for x in range(len(body)):
            placed[x] ^= 1
            assert placed != target
            placed[x] ^= 1
        rows.append(dict(start=hex(a), end=hex(t.fde[a]), symbol=name, offset=len(bodies),
                         source=sha(body), placed=sha(placed), raw=sum(x == y for x, y in zip(body, target)),
                         outside=len(body)-4*len(fields), fields=rels, fde=hex(frame["fde"]),
                         cie=cie.hex(), cfi=cfi.hex(), lsda_va=frame["lsda"], lsda=(lsda or b"").hex()))
        bodies += body
    return bodies, dict(target=state.SHA, guard=guard_path(t), records=rows, controls=controls, placed_table=table.hex())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("builds", nargs=2, type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    t = state.Target()
    imports(t)
    frames = u.Frames(image.read_target(image.NODE.read_bytes()))
    a, b = args.builds
    assert a.resolve() != b.resolve()
    controls = units(a, frames)
    bodies, data = compare(a / "group.o", t, frames, controls)
    assert (bodies, data) == compare(b / "group.o", t, frames, units(b, frames))
    assert corruptions(a, t, frames, controls) == 16
    print("Rejected 16 damaged Rust object inputs")
    print("node115", state.SHA, "two builds agree")
    for r in data["records"]:
        print(r["start"], r["end"], "raw", r["raw"], "outside", r["outside"],
              "fields", len(r["fields"]), "FDE", r["fde"], "CFI surplus 0")
    for name, content in [("bodies.bin", bodies), ("records.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha(content))
    print("225 cells placed, 2204 byte changes and 33 shifted destinations rejected")
    print("Ascending order has four extra caller CFI nops. Uniform flags fail at caller or both helpers.")
