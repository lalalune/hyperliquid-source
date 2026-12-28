"""Rebuild node 115 consensus drop glues 0x5b0ef30, 0x57d99a0 and 0x5a41b30, drops of Result<Option<Vec<Loaded>>, anyhow::Error / E> and Result<Vec<Committed>, E2>, and compare them.

Loaded and its owned types come unchanged from RE-008-node115-consensus-identity-batch-16/source/messages.rs,
copied to messages/src/lib.rs here plus users and the Ee / Eg stand-ins; src/main.rs is that packet node.rs with a bin main.
Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes/rebuild.py
  python3 -B research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes/rebuild.py --attribution
--build runs cargo three times into work/: the candidate uses Cargo.toml with messages codegen-units=5, node 4,
thin LTO, rustc 1.95.0; controls set the release codegen-units of node to 1 and 16, messages keeps 5.
It rewrites rebuilt.hex and records.json; without it the committed excerpt is recompared against the target
and every relocation destination is re-resolved. No captured binary is executed.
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
    dict(name="drop_in_place of Result<Option<Vec<Loaded>>, anyhow::Error> with Loaded the 400-byte consensus block record",
         start=0x5b0ef30, end=0x5b0efab, symbol=[b"drop_in_place$LT$core..result..Result$LT$core..option..Option$LT$alloc..vec..Vec$LT$messages..Loaded$GT$$GT$$C$anyhow..Error$GT$$GT$"]),
    dict(name="drop_in_place of Result<Option<Vec<Loaded>>, E> with E a u8-tagged error enum owning an io::Error or a String",
         start=0x57d99a0, end=0x57d9a34, symbol=[b"drop_in_place$LT$core..result..Result$LT$core..option..Option$LT$alloc..vec..Vec$LT$messages..Loaded$GT$$GT$$C$messages..Ee$GT$$GT$"]),
    dict(name="drop_in_place of Result<Vec<Committed>, E2> with E2 a u8-tagged error enum owning Strings",
         start=0x5a41b30, end=0x5a41bda, symbol=[b"drop_in_place$LT$core..result..Result$LT$alloc..vec..Vec$LT$messages..Committed$GT$$C$messages..Eg$GT$$GT$"]),
    dict(name="drop_in_place of Result<Vec<Split>, NodeError> with Split the 16-byte pair of Arcs and NodeError the RE-012 error layout",
         start=0x5a456b0, end=0x5a45719, symbol=[b"drop_in_place$LT$core..result..Result$LT$alloc..vec..Vec$LT$messages..Split$GT$$C$error..NodeError$GT$$GT$"]),
]
OUT = ROOT / "work/re008-loaded-result-drop"
UNWIND_RESUME = 0x63f0a50
DIRECT = dict([[0x5b50990, "Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"], [0x57e1970, "drop_in_place$LT$std..io..error..Error$GT$"], [0x5b4db60, "Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"], [0x5b4c550, "Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"], [0x5a4b050, "drop_in_place$LT$error..NodeError$GT$"]])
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


def cargo(out, units=None, share=False, features=()):
    flags = "-C link-arg=-Wl,--emit-relocs" + (" -Zshare-generics=yes" if share else "")
    env = dict(os.environ, RUSTFLAGS=flags, CARGO_TARGET_DIR=str(out))
    if units is not None:
        env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(units)
    if share:
        env["RUSTC_BOOTSTRAP"] = "1"
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(HERE / "Cargo.toml")]
    if features:
        cmd += ["--features", ",".join(features)]
    subprocess.run(cmd, check=True, env=env)
    return (out / "release" / "node").read_bytes()


CONTROLS = [
    dict(name="codegen-units=%d" % u, out="cgu%d" % u, units=u, share=False, features=()) for u in (1, 16)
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
                     "codegen-units 5 for the messages crate and 4 for node; messages/src/lib.rs is the types file of "
                     "RE-008-node115-consensus-identity-batch-16 plus one user line, anyhow 1.0.86 (src/node115-base/vendor), global allocator "
                     "SizedAlloc over tikv-jemallocator 0.6.0 symbols in node, -Wl,--emit-relocs link argument",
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
