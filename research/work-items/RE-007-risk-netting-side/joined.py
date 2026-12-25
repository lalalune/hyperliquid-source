"""Resolve the three direct calls and place seven helpers from one static archive."""
from pathlib import Path
from io import BytesIO
from elftools.elf.elffile import ELFFile
import os
import struct
import subprocess
import sys
import tempfile

from drop import A, OUT, IO, INNER, MODEL, P, RUST, SITES, compare, decode, elf, need, uw

GET, HASH, FIND, WRITE, MOVE = 0x4716be0, 0x4717440, 0x3ee6740, 0x45927a0, 0x448bc30
ADD, BOUNDS = 0x64df520, 0x64df620
DEST = {
    GET: [HASH, FIND, 0x6493b30, BOUNDS],
    HASH: [WRITE],
    FIND: [0x647a958, ADD, 0x647a970, ADD, 0x647a850, BOUNDS, 0x647a940, ADD],
    WRITE: [],
}


def dependencies(alternate=False):
    if alternate:
        index = ("work/netting-side-alt", "src/node115-risk-spot-hold-reserve/Cargo.toml", [], ["indexmap"])
    else:
        index = ("work/netting-side-indexmap", "src/node115-risk-leverage-update/Cargo.toml",
                 ["-p", "leverage_update_l1"], ["indexmap"])
    args = []
    for root, manifest, extra, libs in [
        ("work/netting-side-error", MODEL/"Cargo.toml", [],
         ["anyhow", "bytes", "rmp_serde", "serde_json", "tikv_jemallocator"]),
        index
    ]:
        env = os.environ.copy()
        if "indexmap" in libs:
            env["RUSTFLAGS"] = "-Cembed-bitcode=yes"
        cmd = ["cargo", "+1.95.0", "build", "-j", "4", "--locked", "--offline", "--release",
               "--manifest-path", str(manifest), "--target-dir", root] + extra
        print(*cmd)
        subprocess.run(cmd, check=True, env=env)
        directory = Path(root)/"release/deps"
        args.extend(["-L", "dependency="+str(directory)])
        for lib in libs:
            rlib, = directory.glob("lib"+lib+"-*.rlib")
            args.extend(["--extern", lib+"="+str(rlib)])
    return args


def build(tmp, deps):
    tmp.mkdir()
    src = tmp/"side.rs"
    text = Path(__file__).with_name("joined.rs").read_text()
    src.write_text(text.replace("../RE-", str(P.parent.resolve())+"/RE-"))
    subprocess.run(RUST + deps + [src, "--out-dir", tmp], check=True)
    lib = tmp/"libside.a"
    objects = []
    for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if name.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", lib, name])
            objects.append((data, elf.functions(data)))
    return objects


def bind(objects):
    # Follow section-local PLT32 labels inside their own object, and named
    # cross-unit relocations to a unique definition. Never select by length.
    rows = {}

    def visit(a, name, local=None):
        (data, funcs), = [(b, f) for b, f in objects if name in f and (local is None or local is b)]
        body, refs = funcs[name]
        obj = uw.Object(data)
        (_, sec, off, size), = [f for f in obj.functions() if name in f[0]]
        frame = obj.frame(sec, off)
        need(frame["range"] == size == len(body), "symbol/FDE")
        rows[a] = (name, body, refs, frame, data)

    visit(A, "side")
    # The 783-byte caller places the shared drop call at +0x289.
    drop_field = 650 if len(rows[A][1]) == 783 else 649
    for parent, va, field, role in [
        (A, GET, 71, "3get17h"), (A, MOVE, 291, "10transition17h"),
        (A, OUT, drop_field, "errors..Error$GT$"), (GET, HASH, 115, "4hash17h"),
        (GET, FIND, 151, "4find17h"), (HASH, WRITE, 117, "13DefaultHash"),
        (OUT, IO, 309, "std..io..error..Error"), (OUT, INNER, 498, "errors..tm..T")
    ]:
        _, _, refs, _, unit = rows[parent]
        r, = [q for q in refs if q["offset"] == field]
        name = r["symbol"]
        need(role in name and (r["kind"], r["width"], r["addend"]) == (4, 4, -4), "callee")
        visit(va, name.removeprefix(".text."), unit if name.startswith(".text.") else None)
    return rows


def caller(t, rows, promoted=None):
    _, body, refs, _, _ = rows[A]
    raw = t.read(A, t.fde_extent(A))
    x, y = decode(body), decode(raw)
    need((len(body), len(raw), len(x), len(y)) == (776, 783, 181, 181), "caller mismatch")
    need(x[10].op_str == y[10].op_str == "rsp, 0x1c8", "stack")
    fields = {i.address+i.size-4: i for i in x.values()}
    for r, (pc, dest, marker) in zip(refs, sorted(SITES), strict=True):
        i, j = fields[r["offset"]], y[pc]
        direct = dest in (GET, OUT, MOVE)
        if direct:
            need(i.bytes[0] == j.bytes[0] == 0xe8, "direct call")
            marker = rows[dest][0]
        if promoted and dest in promoted:
            need(r["symbol"] == promoted[dest], "promoted constant")
            marker = "anon."
        need(i.mnemonic == j.mnemonic and marker in r["symbol"], "role")
        need(r["kind"] == (4 if direct else 9 if i.mnemonic == "call" else 2), "kind")
        need(r["addend"] == (116 if dest == 0x64fdaf8 else -4), "addend")
        need(A+pc+j.size+struct.unpack("<i", j.bytes[-4:])[0] == dest, "destination")
        print("caller field", r["offset"], pc+j.size-4, hex(dest))
    need(len(refs) == 26 and sum(r["kind"] == 4 for r in refs) == 3, "three direct calls")
    for a in [A, MOVE]:
        _, body, refs, frame, _ = rows[a]
        raw = t.read(a, t.fde_extent(a))
        if a == MOVE:
            need((len(body), len(raw), len(refs)) == (3491, 3317, 58), "transition mismatch")
        print(hex(a), "unmatched", len(body), len(raw), "fields", len(refs), "CFA", frame["cfa"].hex())
        print("object", body.hex())
        print("target", raw.hex())


def loc(data, name):
    e = ELFFile(BytesIO(data))
    table = e.get_section_by_name(".symtab")
    sym, = table.get_symbol_by_name(name)
    section = e.get_section(sym["st_shndx"])
    at = sym["st_value"]
    body = section.data()[at:at+sym["st_size"]]
    rel = e.get_section_by_name(".rela"+section.name)
    r, = [x for x in rel.iter_relocations() if x["r_offset"] == at]
    need(r["r_info_type"] == 1 and len(body) == 24 and not any(body[:8]), "location")
    filename = table.get_symbol(r["r_info_sym"])
    blob = e.get_section(filename["st_shndx"]).data()
    off = filename["st_value"] + r["r_addend"]
    n, line, col = struct.unpack_from("<QII", body, 8)
    need(0 <= off < off+n <= len(blob), "filename")
    return blob[off:off+n], line, col


def locations(t, rows, alternate, links):
    for a in (GET, FIND):
        for r, alt, dest in zip(rows[a][2], alternate[a][2], DEST[a], strict=True):
            if r["kind"] != 2:
                continue
            path, line, col = loc(rows[a][-1], r["symbol"])
            other, old, c = loc(alternate[a][-1], alt["symbol"])
            length, target, column = struct.unpack("<QII", elf.rodata(t, dest+8, 16))
            original = elf.rodata(t, links[dest], length)
            need(col == c == column and original != path and original != other, "path control")
            if dest in (0x6493b30, 0x647a850):
                suffix = b"map.rs" if dest == 0x6493b30 else b"map/core.rs"
                need(path.endswith(b"indexmap-2.10.0/src/"+suffix)
                     and other.endswith(b"indexmap-2.7.1/src/"+suffix)
                     and original.endswith(b"indexmap/src/"+suffix), "indexmap")
                need(line == target and (old == target) == (dest == 0x647a850), "indexmap lines")
            else:
                need(path.endswith(b"hashbrown-0.15.4/src/raw/mod.rs")
                     and other.endswith(b"hashbrown-0.15.2/src/raw/mod.rs")
                     and original.endswith(b"hashbrown-0.15.2/src/raw/mod.rs"), "hashbrown")
                need(line != target and old == target, "hashbrown lines")
            print("Location", hex(dest), "lines", line, old, target, "column", col)


def lookup(t, node, rows, alternate):
    sec = t.secs[".rela.dyn"]
    links = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    need((links[ADD], links[BOUNDS]) == (0x1681da0, 0x1680cbf), "panic slots")
    locations(t, rows, alternate, links)
    bindings = {}
    for va, destinations in DEST.items():
        _, code, refs, f, _ = rows[va]
        native = node.frame(va)
        raw = t.read(va, t.fde_extent(va))
        need(len(code) == len(raw), "lookup size")
        for key in ("range", "cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
            need(f[key] == native[key], key)
        placed = bytearray(code)
        for r, dest in zip(refs, destinations, strict=True):
            pos, name = r["offset"], r["symbol"]
            kind = 4 if dest in DEST else 9 if dest in (ADD, BOUNDS) else 2
            need((r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "lookup field")
            need(code[pos:pos+4] == bytes(4), "RELA")
            if kind == 4:
                need(name.removeprefix(".text.") == rows[dest][0], "callee")
            if kind == 9:
                need(("panic_const_add_overflow" if dest == ADD else "panic_bounds_check") in name, "panic")
            if kind == 2:
                need(name.startswith("anon."), "Location")
            need(bindings.setdefault(name, dest) == dest, "symbol alias")
            struct.pack_into("<i", placed, pos, dest-va-pos-4)
            print("lookup field", hex(va), pos, kind, hex(dest))
        result = elf.bp.compare(code, raw, elf.strip(refs))
        need(result["relocation_qualified"] and placed == raw, "placement")
        print(hex(va), "raw", result["raw_equal_bytes"], "placed", len(raw), "CFA", f["cfa"].hex())
        print("object", code.hex())
        print("target", raw.hex())
        for i in range(len(code)):
            bad = bytearray(raw)
            bad[i] ^= 1
            masked = elf.bp.compare(code, bytes(bad), elf.strip(refs))
            field = any(r["offset"] <= i < r["offset"]+4 for r in refs)
            need(masked["relocation_qualified"] == field and placed != bad, "mutation")
        for shift in (-1, 1):
            need(placed != t.read(va+shift, len(raw)), "shift")
        if va == GET:
            decoded = decode(raw)
            need(decoded[0x18].op_str == "rbx, 1", "one row")
            need(decoded[0x22].op_str.endswith("[rsi]") and decoded[0x34].op_str.endswith("[rsi + 0x10]"),
                 "both key fragments")
            need(decoded[0x26].op_str.endswith("[r12 + 0x80]") and decoded[0x39].op_str.endswith("[r12 + 0x90]"),
                 "row key")
            need(decoded[0xa9].op_str == "rax, rax, 0x98", "row stride")
            print("single row compares bytes 0..16 and 16..20 at bucket +128, stride 152")
            struct.pack_into("<i", placed, 151, 0x3ee6af0-va-155)
            need(placed != raw, "notification search substituted")


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    deps = dependencies()
    print("twice", *RUST)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        rows = bind(build(Path(tmp)/"a", deps))
        again = bind(build(Path(tmp)/"b", deps))
        alternate = bind(build(Path(tmp)/"control", dependencies(True)))
        for a in rows:
            need(rows[a][:4] == again[a][:4], "second build")
            need(rows[a][1] == alternate[a][1], "alternative compiler text")
            need(elf.strip(rows[a][2]) == elf.strip(alternate[a][2]), "alternative fields")
            need(rows[a][3] == alternate[a][3], "alternative unwind")
    print("alternate locked build has identical code, field layout and frames for nine symbols")
    caller(t, rows)
    lookup(t, node, rows, alternate)
    compare(t, node, rows[A][-1], {a: rows[a][:3] for a in (OUT, IO, INNER)})
    print("seven helpers, 2641 byte edits, 14 shifts and wrong find rejected")


if __name__ == "__main__":
    main()
