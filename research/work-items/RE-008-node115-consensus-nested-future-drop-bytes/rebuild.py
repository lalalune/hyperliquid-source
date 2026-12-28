"""Rebuild node 115 consensus drop glue 0x5a48650, an async fn future whose awaitee is another async fn future, and compare it.

Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py
  python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py --attribution
--build runs cargo three times into work/: the candidate is codegen-units=1 on stable rustc;
controls are codegen-units=4 and 16. It rewrites rebuilt.hex and records.json; without it the
committed excerpt is recompared against the target and every relocation destination is re-resolved.
No captured binary is executed.
"""
import hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [
    dict(name="drop_in_place of the async fn x<T> future (T = async move block future awaiting big()) whose awaitee is the async fn y<T> future holding OuterG<T>",
         start=0x5a48650, end=0x5a486c3, symbol=(b"drop_in_place$LT$nested_future_drop..x$LT$nested_future_drop..fut..",)),
    dict(name="drop_in_place of the async fn x2<F> future whose awaitee is the async fn y2<F> future holding OuterG<F> and a 40-byte local",
         start=0x5a44740, end=0x5a447a1, symbol=(b"drop_in_place$LT$nested_future_drop..x2$LT$nested_future_drop..F$GT$",)),
    dict(name="drop_in_place of the async fn y3<T> future (T = async move block future awaiting big()) holding OuterG<T> across a yield",
         start=0x5a486d0, end=0x5a48720, symbol=(b"drop_in_place$LT$nested_future_drop..y3$LT$nested_future_drop..fut..",)),
    dict(name="drop_in_place of the async fn y4<F> future holding OuterG<F> and a 40-byte local across an await on a 1-byte ready future",
         start=0x5a44a60, end=0x5a44aa0, symbol=(b"drop_in_place$LT$nested_future_drop..y4$LT$nested_future_drop..F$GT$",)),
    dict(name="drop_in_place of Box<T> with a 0x2a00-byte T whose drop is out of line",
         start=0x5b133d0, end=0x5b1340e, symbol=(b"drop_in_place$LT$alloc..boxed..Box$LT$nested_future_drop..Bg$GT$",)),
    dict(name="drop_in_place of Box<T> with a 0x1158-byte T whose drop is out of line (first copy)",
         start=0x2aa29c0, end=0x2aa29fe, symbol=(b"drop_in_place$LT$alloc..boxed..Box$LT$nested_future_drop..Bg2$GT$",)),
    dict(name="drop_in_place of Box<T> with a 0x1158-byte T whose drop is out of line (second copy)",
         start=0x2c8e900, end=0x2c8e93e, symbol=(b"drop_in_place$LT$alloc..boxed..Box$LT$nested_future_drop..Bg3$GT$",)),
    dict(name="drop_in_place of a struct { 24-byte no-drop prefix, Arc<A>, U with an upstream Drop impl, Z } (first copy)",
         start=0x2aa2190, end=0x2aa21f4, symbol=(b"drop_in_place$LT$nested_future_drop..Sx$GT$",)),
    dict(name="drop_in_place of a struct { 24-byte no-drop prefix, Arc<A>, U with an upstream Drop impl, Z } (second copy)",
         start=0x2c8e090, end=0x2c8e0f4, symbol=(b"drop_in_place$LT$nested_future_drop..Sx2$GT$",)),
    dict(name="drop_in_place of a struct { 24-byte no-drop prefix, hash table of 40-byte Copy entries, U with an upstream Drop impl, Z } (first copy)",
         start=0x2aaa060, end=0x2aaa0dc, symbol=(b"drop_in_place$LT$nested_future_drop..Sy$GT$",)),
    dict(name="drop_in_place of a struct { 24-byte no-drop prefix, hash table of 40-byte Copy entries, U with an upstream Drop impl, Z } (second copy)",
         start=0x2c928c0, end=0x2c9293c, symbol=(b"drop_in_place$LT$nested_future_drop..Sy2$GT$",)),
    dict(name="drop_in_place of a struct { Z, String, Wv with an upstream Drop impl over a Vec<u8> } (first copy)",
         start=0x2ab4880, end=0x2ab4921, symbol=(b"drop_in_place$LT$nested_future_drop..Sv$LT$nested_future_drop..Zt$GT$$GT$",)),
    dict(name="drop_in_place of a struct { Z, String, Wv with an upstream Drop impl over a Vec<u8> } (second copy)",
         start=0x2c9a120, end=0x2c9a1c1, symbol=(b"drop_in_place$LT$nested_future_drop..Sv$LT$nested_future_drop..Zt5$GT$$GT$",)),
    dict(name="drop_in_place of Box<enum> with a 0xe8-byte enum (u32 tag; variant 1 owns a payload with outlined drop)",
         start=0x2aad8a0, end=0x2aad8e7, symbol=(b"drop_in_place$LT$alloc..boxed..Box$LT$nested_future_drop..Qe$GT$",)),
    dict(name="drop_in_place of a struct { Arc<A>, Arc<B>, Arc<B> } whose Arc payload drops can unwind",
         start=0x5a56f00, end=0x5a56f94, symbol=(b"drop_in_place$LT$nested_future_drop..T3$GT$",)),
    dict(name="drop_in_place of a struct { Option<A> with outlined drop, String, Wv with an upstream Drop impl over a Vec<u8> }",
         start=0x2df9c40, end=0x2df9ce3, symbol=(b"drop_in_place$LT$nested_future_drop..Sq$GT$",)),
    dict(name="drop_in_place of a struct { 32-byte value whose Drop zeroes it and then stores the constant [1, 0, 0, 0], Arc<A> } (first copy)",
         start=0x2aba8d0, end=0x2aba915, symbol=(b"drop_in_place$LT$nested_future_drop..Sk$GT$",)),
    dict(name="drop_in_place of a struct { 32-byte value whose Drop zeroes it and then stores the constant [1, 0, 0, 0], Arc<B> } (second copy)",
         start=0x2c9dc30, end=0x2c9dc75, symbol=(b"drop_in_place$LT$nested_future_drop..Sk2$GT$",)),
    dict(name="drop_in_place of a struct { String, Arc<A>, Z with an outlined drop }",
         start=0x2ac9270, end=0x2ac92cf, symbol=(b"drop_in_place$LT$nested_future_drop..Sw$LT$",)),
    dict(name="drop_in_place of a struct { Box<dyn Trait>, u64, X with an outlined drop, Y with an outlined drop } (first copy)",
         start=0x2a931a0, end=0x2a93269, symbol=(b"drop_in_place$LT$nested_future_drop..Zr$LT$nested_future_drop..Xa$C$",)),
    dict(name="drop_in_place of a struct { Box<dyn Trait>, u64, X with an outlined drop, Y with an outlined drop } (second copy)",
         start=0x2c820f0, end=0x2c821b9, symbol=(b"drop_in_place$LT$nested_future_drop..Zr$LT$nested_future_drop..Xb$C$",)),
]
OUT = ROOT / "work/re008-nested-future-drop"
UNWIND_RESUME = 0x63f0a50
DIRECT = {0x5a3a2c0: "nested_future_drop..big..$u7b$$u7b$closure", 0x5a411d0: "nested_future_drop..Outer",
          0x5a5b3b0: "nested_future_drop..F$GT$", 0x5a41a80: "nested_future_drop..Outer$GT$",
          0x5b0aa00: "nested_future_drop..Bg$GT$", 0x2a973a0: "nested_future_drop..Bg2$GT$",
          0x2c85400: "nested_future_drop..Bg3$GT$", 0x2a931a0: "nested_future_drop..Zt$GT$",
          0x2c820f0: "nested_future_drop..Zt2$GT$", 0x2abbcc0: "nested_future_drop..Zt$GT$",
          0x2c9f2c0: "nested_future_drop..Zt5$GT$", 0x2ab9910: "..Wv$GT$", 0x2c9d5b0: "..Wv$GT$",
          0x2a95c40: "nested_future_drop..Pl$GT$", 0x2df6940: "nested_future_drop..G$GT$", 0x2dfcf60: "..Wv$GT$",
          0x2ac1fb0: "nested_future_drop..Zt$GT$", 0x2ab92a0: "nested_future_drop..Xa$GT$",
          0x2c9cea0: "nested_future_drop..Xb$GT$", 0x2a03490: "nested_future_drop..Ya$GT$",
          0x2aa8a20: "Box$LT$dyn$u20$nested_future_drop..Tr$GT$", 0x2c91ad0: "Box$LT$dyn$u20$nested_future_drop..Tr$GT$"}
KINDS = dict([(2, 'PC32'), (4, 'PLT32'), (9, 'GOTPCREL'), (41, 'GOTPCRELX'), (42, 'REX_GOTPCRELX')])


def shdrs(data):
    shoff = struct.unpack_from('=Q', data, 40)[0]
    entsize, count, _ = struct.unpack_from('=HHH', data, 58)
    return [struct.unpack_from('=IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]


def va_bytes(data, va, n):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ != 8 and flags & 2 and addr <= va and va + n <= addr + size:
            return data[off + va - addr:off + va - addr + n]
    raise ValueError('VA outside allocated sections')


def sym_name(data, rows, symtab, index, addend=0):
    """Name of a relocation symbol; a section symbol resolves to the function at section + addend + 4."""
    st_name, st_info, _, shndx, _, _ = struct.unpack_from("=IBBHQQ", data, symtab[4] + 24 * index)
    strtab = rows[symtab[6]][4]
    if st_info & 0xf != 3:
        return data[strtab + st_name:data.index(bytes(1), strtab + st_name)].decode()
    want = rows[shndx][3] + addend + 4
    for i in range(symtab[5] // 24):
        n, info, _, _, value, _ = struct.unpack_from("=IBBHQQ", data, symtab[4] + 24 * i)
        if info & 0xf == 2 and value == want:
            return data[strtab + n:data.index(bytes(1), strtab + n)].decode()
    return "section+0x%x" % (addend + 4)


def function_and_relocations(data, SYMBOL_PART):
    rows = shdrs(data)
    syms = []
    for _, typ, _, _, off, size, link, _, _, _ in rows:
        if typ == 2:
            stroff = rows[link][4]
            for i in range(size // 24):
                st_name, st_info, _, _, value, sz = struct.unpack_from('=IBBHQQ', data, off + 24 * i)
                s = data[stroff + st_name:data.index(b'\0', stroff + st_name)]
                if any(q in s for q in SYMBOL_PART) and b".llvm." not in s and st_info & 0xf == 2:
                    syms.append((s.decode(), value, sz))
    if not syms or len(set(z for _, _, z in syms)) != 1:
        raise ValueError("Expected rebuilt function copies of one size, found %r" % syms)
    sym, va, size = min(syms, key=lambda r: r[1])
    relocs = []
    for _, typ, _, _, off, rsize, link, info, _, _ in rows:
        if typ == 4 and rows[info][3] <= va < rows[info][3] + rows[info][5]:
            for i in range(rsize // 24):
                r_off, r_info, addend = struct.unpack_from('=QQq', data, off + 24 * i)
                if va <= r_off < va + size:
                    relocs.append(dict(offset=r_off - va, width=4, type=r_info & 0xffffffff, addend=addend,
                                       symbol=sym_name(data, rows, rows[link], r_info >> 32, addend)))
    relocs.sort(key=lambda r: r['offset'])
    return sym, va, va_bytes(data, va, size), relocs


def target_data():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError('Target identity differs')
    return data


def got_relative(data, slot):
    found = []
    for _, typ, flags, _, off, size, _, _, _, _ in shdrs(data):
        if typ == 4 and flags & 2:
            for i in range(size // 24):
                o, info, add = struct.unpack_from('=QQq', data, off + 24 * i)
                if o == slot:
                    found.append((info & 0xffffffff, add))
    return found


def source_data_bytes(binary, va, body, relocs):
    """16 bytes the rebuilt symbol reads through each PC32 data reference (resolved in the linked rebuild)."""
    out = {}
    for r in relocs:
        if r["type"] == 2:
            disp = struct.unpack_from("<i", body, r["offset"])[0]
            out[str(r["offset"])] = va_bytes(binary, va + r["offset"] + 4 + disp, 16).hex()
    return out


def target_destinations(data, relocs, START):
    rows = []
    for r in relocs:
        pc = START + r["offset"]
        disp = struct.unpack("<i", va_bytes(data, pc, 4))[0]
        dest = pc + 4 + disp
        if va_bytes(data, pc - 1, 1) in (b"\xe8", b"\xe9"):
            rows.append(dict(offset=r["offset"], direct_call=dest))
            continue
        if r["type"] == 2:
            rows.append(dict(offset=r["offset"], data_ref=dest, target_bytes=va_bytes(data, dest, 16).hex()))
            continue
        dyn = got_relative(data, dest)
        rows.append(dict(offset=r["offset"], got_slot=dest, slot_disk_value=struct.unpack("<Q", va_bytes(data, dest, 8))[0],
                         dynamic_relocations=[dict(type=t, addend=a) for t, a in dyn]))
    return rows


def direct_callers(data, START):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ == 1 and flags & 4 and addr <= START < addr + size:
            text = data[off:off + size]
            out = []
            for m in re.finditer(b'[\xe8\xe9]', text):
                i = m.start()
                if i + 5 <= size and addr + i + 5 + struct.unpack_from('<i', text, i + 1)[0] == START:
                    out.append(dict(pc=addr + i, opcode=text[i]))
            return out
    raise ValueError('no text section')


def fde_extent(data, START):
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    rows = [f for f in fdes if f['start'] <= START < f['end']]
    return [dict(start=f['start'], end=f['end'], lsda=f['lsda'], section=f['section']) for f in rows]


def cargo(out, units=1, share=False, features=()):
    flags = "-C link-arg=-Wl,--emit-relocs" + (" -Zshare-generics=yes" if share else "")
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units), RUSTFLAGS=flags, CARGO_TARGET_DIR=str(out))
    if share:
        env["RUSTC_BOOTSTRAP"] = "1"
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(HERE / "Cargo.toml")]
    if features:
        cmd += ["--features", ",".join(features)]
    subprocess.run(cmd, check=True, env=env)
    return (out / "release" / "nested-future-drop").read_bytes()


CONTROLS = [
    dict(name="codegen-units=%d" % u, out="cgu%d" % u, units=u, share=False, features=()) for u in (4, 16)
]


def control_row(binary, tgt, symbol):
    try:
        sym, va, body, relocs = function_and_relocations(binary, symbol)
    except ValueError as e:
        return dict(present=False, note=str(e)[:200])
    row = dict(present=True, source_symbol=sym, source_length=len(body), same_length=len(body) == len(tgt),
               source_body_sha256=hashlib.sha256(body).hexdigest())
    if len(body) == len(tgt):
        row["comparison"] = byte_progress.compare(body, tgt, relocs)
    return row


def build():
    data = target_data()
    built = cargo(OUT / "cand")
    controls = [(c, cargo(OUT / c["out"], c["units"], c["share"], c["features"])) for c in CONTROLS]
    records, hexes = [], []
    for t in TARGETS:
        START, END = t["start"], t["end"]
        tgt = va_bytes(data, START, END - START)
        sym, va, body, relocs = function_and_relocations(built, t["symbol"])
        cmp = byte_progress.compare(body, tgt, relocs)
        records.append(dict(name=t["name"], start=START, end=END,
                      target_body_sha256=hashlib.sha256(tgt).hexdigest(),
                      source_symbol=sym, source_va=va, source_offset=sum(len(h) for h in hexes),
                      source_length=len(body),
                      source_body_sha256=hashlib.sha256(body).hexdigest(),
                      relocations=[dict((k, r[k]) for k in ("offset", "width", "type", "addend")) for r in relocs],
                      source_relocation_symbols=[r["symbol"] for r in relocs],
                      relocation_kinds=sorted(set(KINDS.get(r["type"], str(r["type"])) for r in relocs)),
                      target_relocation_destinations=target_destinations(data, relocs, START),
                      source_data_bytes=source_data_bytes(built, va, body, relocs),
                      comparison=cmp,
                      controls=[dict(control_row(b, tgt, t["symbol"]), name=c["name"]) for c, b in controls],
                      direct_callers=direct_callers(data, START), fde=fde_extent(data, START)))
        hexes.append(body)
    (HERE / "rebuilt.hex").write_text(b"".join(hexes).hex() + "\n", encoding="utf-8")
    version = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    doc = dict(target_sha256=TARGET_SHA256, component="consensus", toolchain=version,
               build="cargo +1.95.0 build --release --offline --locked; lto=thin, overflow-checks, "
                     "codegen-units=1, tokio 1.53.1 (full), upstream path crate future-field-up owns the Arc "
                     "payload types and one user of each (shared with RE-008-node115-consensus-future-field-drop-bytes), tikv-jemallocator 0.6.0 global allocator, "
                     "-Wl,--emit-relocs link argument (link-time only)",
               records=records)
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def check():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    blob = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding="utf-8"))
    data = target_data()
    out = []
    assert [(r["start"], r["end"]) for r in doc["records"]] == [(t["start"], t["end"]) for t in TARGETS]
    for rec in doc["records"]:
        START, END = rec["start"], rec["end"]
        body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        tgt = va_bytes(data, START, END - START)
        assert hashlib.sha256(body).hexdigest() == rec["source_body_sha256"]
        assert hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"]
        cmp = byte_progress.compare(body, tgt, rec["relocations"])
        assert cmp == rec["comparison"], "comparison drifted"
        assert cmp["relocation_qualified"] and cmp["bytes"] == END - START
        dest = target_destinations(data, rec["relocations"], START)
        assert dest == rec["target_relocation_destinations"]
        for d, sym in zip(dest, rec["source_relocation_symbols"]):
            if "data_ref" in d:
                assert d["target_bytes"] == rec["source_data_bytes"][str(d["offset"])], d
            elif "direct_call" in d:
                ok = (d["direct_call"], sym) == (UNWIND_RESUME, "_Unwind_Resume") or (
                    d["direct_call"] in DIRECT and DIRECT[d["direct_call"]] in sym)
                assert ok, (d, sym)
            else:
                assert d["slot_disk_value"] == 0 and len(d["dynamic_relocations"]) == 1, d
                assert d["dynamic_relocations"][0]["type"] == 8, d
        assert direct_callers(data, START) == rec["direct_callers"]
        fde = fde_extent(data, START)
        assert fde == rec["fde"] and len(fde) == 1 and (fde[0]["start"], fde[0]["end"]) == (START, END)
        masked = set(o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + 4))
        k = next(i for i in range(len(body)) if i not in masked and body[i] == tgt[i])
        bad = bytearray(body)
        bad[k] ^= 0xff
        assert not byte_progress.compare(bytes(bad), tgt, rec["relocations"])["relocation_qualified"]
        try:
            byte_progress.compare(body[:-1], tgt, rec["relocations"])
        except ValueError:
            pass
        else:
            raise AssertionError("truncated body accepted")
        out.append(cmp)
    return out


def attribution():
    """Print the FDE holding each direct caller and the consensus Location lines it references."""
    data = target_data()
    closure = json.loads((ROOT / 'research/work-items/RE-008-node115-consensus-closure/records.json').read_text(encoding="utf-8"))
    loc = {}
    for fl in closure['files']:
        for l in fl['locations']:
            for d in l['referencing_fdes']:
                loc.setdefault(d, set()).add(fl['path'].split('src/')[-1] + ':' + str(l['line']))
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    for t in TARGETS:
        for c in direct_callers(data, t['start']):
            f = [e for e in fdes if e['start'] <= c['pc'] < e['end']]
            k = hex(f[0]['start']) if f else '?'
            print('caller', hex(c['pc']), 'fde', k, hex(f[0]['end']) if f else '?', sorted(loc.get(k, [])))


if __name__ == '__main__':
    if '--attribution' in sys.argv:
        attribution()
        sys.exit(0)
    if '--build' in sys.argv:
        build()
    for c in check():
        print(json.dumps(dict((k, c[k]) for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes',
              'equal_non_relocation_bytes', 'non_relocation_bytes', 'relocation_qualified')), sort_keys=True))
