"""RE-009 #3923. Compare the complete #115 metadata resolver and its bindings."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
sys.path[:0] = [str(ITEMS / "RE-009-node115-abci-action-envelope"), "tools"]
from measure import Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, PARENT = 0x50d9c50, 0x50da0d2, 0x595aff0
TABLE, IV, COPY = 0x91a380, 0x457ae0, 0x64df508
A, B, TEMPLATE = 0x91c2d9, 0x91c2ef, 0x43376d
LITERALS = {A:b"invalid signatures (a)", B:b"invalid signatures (b)",
            TEMPLATE:b"\x0finvalid index: \xc0\x04 != \xc0\0"}
GOT = {
    0x64df480:0x6355830, 0x64df488:0x160bee0, 0x64df510:0x160b3a0, 0x64df518:0x160bcd0,
    0x64df4a0:0x635de30, 0x64e0ad0:0x1506e40, 0x64e0af0:0x1507680,
    0x64e0a98:0x1689420, 0x64df6e8:0x141e3a0, 0x64df498:0x141e264,
}
# Effective reference VAs in native instruction order and required object symbol roles.
EDGES = [
    (0x64df480, "_rjem_malloc"), (0x50a3d90, "serde_json..value..Value$GT$9serialize"),
    (0x64df488, "Platform6detect"), (IV, "anon."), (IV+16, "anon."),
    (0x64df510, "Hasher6update"), (0x64df518, "Hasher8finalize"),
    (0x64df4a0, "_rjem_sdallocx"), (0x64e0ad0, "check_a"), (0x64e0af0, "check_b"),
    (TABLE, ".rodata._ZN7resolve7resolve"), (0x5b491c0, "alloc..vec..Vec$LT$T$C$A"),
    (0x64df480, "_rjem_malloc"), (COPY, "memcpy"), (0x4ed0440, "indexmap..map..IndexMap"),
    (0x4ece7e0, "anyhow..Error$GT$4from"), (0x57c3920, "resolve..Indexed$LT$node_artifacts..NodeMetadata"),
    (0x4ece7e0, "anyhow..Error$GT$4from"), (0x64e0a98, "num3impyNtB9_7Display3fmt"),
    (TEMPLATE, ".Lanon."), (0x64df6e8, "12format_inner"), (0x4ece230, "anyhow..Error$GT$3msg"),
    (A, ".rodata..Lanon."), (B, ".rodata..Lanon."), (0x4ece1f0, "anyhow..Error$GT$3msg"),
    (0x64df498, "12handle_error"), (0x64df498, "12handle_error"),
    (0x64df4a0, "_rjem_sdallocx"), (0x63f0a50, "_Unwind_Resume"),
]
LOCKS = ["RE-009-i3923-abci-lthash-entry-link", "RE-009-node115-abci-state-writer-copies/probe",
         "RE-008-i3916-indexed-node-metadata"]
ALTERNATES = {
    "inline": ("digest.rs", "pub fn hash_bytes", "#[inline]\npub fn hash_bytes"),
    "comparison": ("resolve.rs", "hyperliquid_index != required", "hyperliquid_index == required"),
    "literal": ("resolve.rs", "invalid signatures (a)", "invalid signatures (z)"),
    "slot": ("resolve.rs", "if !check_a(chain,", "if !check_b(chain,"),
}


def fields(obj, sec):
    return [dict(offset=k, width=4, kind=kind, addend=add)
            for k,(kind,_,add) in sorted(obj.relocations(sec).items())]


def extract(folder):
    main, = folder.glob("resolve.resolve.*.rcgu.o")
    obj = uw.Object(main.read_bytes())
    others = [uw.Object(p.read_bytes()) for p in sorted(folder.glob("resolve.blake3-*.rcgu.o"))]
    funcs = {name:(m,s,p,n) for m in [obj,*others] for names,s,p,n in m.functions() for name in names}
    fn, = [name for name in funcs if name.startswith("_ZN7resolve7resolve17h")]
    _, sec, off, size = funcs[fn]
    require(off == 0 and size == len(obj.section(sec)), "whole function")
    symbols, helpers, constants = [], {}, {}
    for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        name = obj.symbol(idx)
        symbols.append(name)
        if name in funcs:
            m, s, pos, n = funcs[name]
            require(pos == 0 and n == len(m.section(s)), "helper extent")
            helpers[name] = m.section(s), fields(m,s)
        if kind != 2:
            continue
        if name == ".rodata."+fn:
            table, delta = obj.place((kind,idx,add+4))
            require(delta == 0 and obj.section(table) == bytes(24), "table extent")
            jumps = []
            for k,(kt,sym,a) in sorted(obj.relocations(table).items()):
                s, dest = obj.place((kt,sym,a))
                require(s == sec and k == len(jumps)*4 and kt == 2, "table target")
                jumps.append(dict(offset=k, kind=kt, addend=a, destination=VA+dest-k))
            require(len(jumps) == 6, "six value arms")
        else:
            _, stype, s, pos, n = obj.syms[idx]
            owner = obj
            if not s:
                (owner,s,pos,n), = [(m,i,v,z) for m in others for nm,k,i,v,z in m.syms
                                    if i and k == 1 and m.text(nm) == name]
            elif stype == 3:
                require(pos == 0, "section symbol")
                n = len(owner.section(s))
            require(n > 0 and 0 <= add+4 < n, "data symbol")
            constants[at] = owner.section(s)[pos:pos+n]
    return dict(symbol=fn, code=obj.section(sec), relocations=fields(obj, sec),
                symbols=symbols, frame=obj.frame(sec,0), constants=constants,
                jumps=jumps, helpers=helpers)


def build(variant):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        for name in ("digest.rs", "resolve.rs", "cases.rs"):
            src = (HERE/name).read_text(encoding="utf-8")
            if variant in ALTERNATES:
                file, old, new = ALTERNATES[variant]
                if name == file:
                    require(src.count(old) == 1, old)
                    src = src.replace(old, new)
            (folder/name).write_text(src, encoding="utf-8")
        subprocess.run(["bash", HERE/"build.sh", sys.argv[1], variant], cwd=folder, check=True)
        return extract(folder)


def context(t):
    raw = t.body(PARENT)
    edges = {i.address:d for i,d in refs(t, PARENT, raw).values()}
    require(edges[0x595b0e7] == VA and edges[0x595b033] == 0x50db530, "startup edge")
    require(t.read(t.relative[edges[0x595b000]],13) == b"node_metadata", "startup key")
    expected = {0x595b0d4:"movzx edx, bpl", 0x595b0d8:"lea rdi, [rsp + 0x10]",
                0x595b0dd:"lea rsi, [rsp + 0x88]", 0x595b0e5:"xor ecx, ecx",
                0x595b0ec:"cmp dword ptr [rsp + 0x10], 1",
                0x595b0fa:"mov rax, qword ptr [rsp + 0x40]", 0x595b108:"cmp rbx, rax"}
    ops = {i.address:f"{i.mnemonic} {i.op_str}" for i in t.disassemble(PARENT, raw)}
    require(all(ops[k] == v for k,v in expected.items()), "absent index and hv")
    return dict(start=PARENT, sha256=sha(raw), key="node_metadata", call=0x595b0e7,
                anchors={hex(k):v for k,v in expected.items()})


def external(t):
    def section(name):
        s, = [s for s in t.sections if s["name"] == name]
        return t.read(s["address"], s["size"])
    r, = [info for k,info,a in struct.iter_unpack("<QQq", section(".rela.dyn"))
          if k == COPY and info & 0xffffffff == 6 and a == 0]
    off, = struct.unpack_from("<I", section(".dynsym"), 24*(r>>32))
    require(section(".dynstr")[off:].split(b"\0",1)[0] == b"memcpy", "copy slot")
    require(imports(t)[0x63f0a50] == "_Unwind_Resume", "resume PLT")
    require(all(t.relative[slot] == dest for slot,dest in GOT.items()), "RELATIVE slots")


def jump_table(t, model):
    raw = t.read(TABLE,24)
    starts = {i.address for i in t.disassemble(VA, t.body(VA))}
    packed = bytearray(24)
    for row in model["jumps"]:
        k, dest = row["offset"], row["destination"]
        require(dest in starts and dest == TABLE+struct.unpack_from("<i",raw,k)[0], "value arm")
        struct.pack_into("<i",packed,k,dest-TABLE)
        bad = bytearray(raw)
        bad[k] ^= 1
        require(dest != TABLE+struct.unpack_from("<i",bad,k)[0], "changed table")
    require(packed == raw, "table placement")
    return dict(start=TABLE, raw=raw.hex(), entries=model["jumps"])


def compare_helper(t, model, name, dest):
    source, rows = model["helpers"][name]
    native = t.body(dest)
    info = dict(source_size=len(source), target_size=len(native),
                source_sha256=sha(source), target_sha256=sha(native))
    if len(source) == len(native):
        info["comparison"] = compare(source,native,rows)
        require(info["comparison"]["relocation_qualified"], name)
    return info


def bindings(t, model):
    native, source = t.body(VA), model["code"]
    fields = model["relocations"]
    edges = refs(t,VA,native)
    require(set(edges) == {r["offset"] for r in fields}, "all external fields")
    placed, used = bytearray(source), set()
    helpers, links = {}, []
    for r, sym, (address, token) in zip(fields, model["symbols"], EDGES, strict=True):
        k = r["offset"]
        insn, found = edges[k]
        kind = 9 if address in GOT or address == COPY else 2 if k in model["constants"] or address == TABLE else 4
        op = "lea" if address in LITERALS or address == TABLE else (
            "movups" if address in (IV,IV+16) else "mov" if address == 0x64e0a98 else "call")
        add = 12 if address == IV+16 else -4
        require(address == found and token in sym and insn.mnemonic == op, token)
        require(r["kind"] == kind and r["addend"] == add and source[k:k+4] == bytes(4), "RELA")
        dest = GOT.get(address,address)
        link = dict(pc=hex(insn.address), symbol=sym, effective_va=hex(address), destination=hex(dest))
        if dest in LITERALS:
            literal = LITERALS[dest]
            require(model["constants"][k] == literal == t.read(dest,len(literal)), "literal")
            link["literal"] = literal.hex()
        elif dest in (IV,IV+16):
            iv = model["constants"][k]
            require(len(iv) == 32 and iv == t.read(IV,32), "BLAKE3 initial value")
            link["literal"] = iv[add+4:add+20].hex()
        elif dest not in (TABLE, COPY, 0x63f0a50):
            link["fde_sha256"] = sha(t.body(dest))
            if sym in model["helpers"] and dest not in helpers:
                helpers[dest] = compare_helper(t,model,sym,dest)
        # For the second SIMD load S is still the beginning of the 32-byte IV.
        symbol_va = IV if address == IV+16 else address
        struct.pack_into("<i",placed,k,symbol_va+add-VA-k)
        used.update(range(k,k+4))
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(source,bad,fields)["relocation_qualified"] and
                refs(t,VA,bad)[k][1] != address, "redirect")
        links.append(link)
    require(placed == native and len(used) == 116, "whole body placement")
    for k in set(range(len(native))) - used:
        bad = bytearray(native)
        bad[k] ^= 1
        require(not compare(source,bad,fields)["relocation_qualified"], "changed opcode")
    matched = {a for a,h in helpers.items() if "comparison" in h}
    require(matched == {0x160bee0,0x160b3a0,0x160bcd0,0x5b491c0,0x4ece7e0,0x4ece1f0},
            "helper comparisons")
    print("helper lengths (source, native)", [(hex(a),h["source_size"],h["target_size"])
                                              for a,h in helpers.items()])
    return links, {hex(a):v for a,v in helpers.items()}


def measure(t, model):
    source, fields = model["code"], model["relocations"]
    native = t.body(VA)
    require(len(source) == len(native) == END-VA, "resolver extent")
    cmp = compare(source,native,fields)
    require(cmp["relocation_qualified"], "fixed bytes")
    frame = uw.Image(t.data).frame(VA)
    require(uw.differences(model["frame"],frame) == ["personality"] and
            model["frame"]["personality"] == "rust_eh_personality" and
            frame["personality"] == "0x5cad7b0" and len(frame["sites"]) == 3, "unwind")
    require("range" in uw.differences(dict(model["frame"],range=1153),frame), "short FDE")
    table = jump_table(t, model)
    links, helpers = bindings(t, model)
    peers = [a for a,r in t.fdes.items() if r["end"]-a == END-VA]
    hits = [a for a in peers if compare(source,t.body(a),fields)["relocation_qualified"]]
    require(hits == [VA], "unique resolver")
    print(hex(VA), "raw", cmp["raw_equal_bytes"], "fixed", cmp["non_relocation_bytes"],
          "placed", len(source), "fields", len(fields), "unique of", len(peers))
    print("CFI and LSDA agree, sites", frame["sites"])
    print("six jump table destinations", [hex(x["destination"]) for x in model["jumps"]])
    return dict(start=VA, end=END, source_offset=0, source_body_sha256=sha(source),
                target_body_sha256=sha(native), comparison=cmp, relocations=fields,
                symbol=model["symbol"], bindings=links, helpers=helpers, table=table,
                object_frame=model["frame"], unwind=frame, peers=len(peers), hits=hits)


def main():
    t = Target()
    require(sha(t.data) == SHA, "target")
    print("node #115", SHA)
    parent = context(t)
    external(t)
    model = build("test")
    row = measure(t, model)
    require(model == build("repeat"), "repeat build")
    data = model["code"]
    controls = []
    for variant in ALTERNATES:
        alt = build(variant)
        code = alt["code"]
        cmp = compare(code,t.body(VA),alt["relocations"]) if len(code) == END-VA else None
        if variant == "inline":
            require(len(code) == 1156, "landing pad control")
        elif variant == "comparison":
            require(cmp is None or not cmp["relocation_qualified"], "index test")
        else:
            require(cmp is not None and cmp["relocation_qualified"], "masked control")
            try:
                bindings(t, alt)
            except ValueError as err:
                require(str(err) == {"literal":"literal", "slot":"check_a"}[variant],
                        "different reason for rejection")
            else:
                raise ValueError("incorrect binding accepted")
        print("rejected", variant, len(code), "equal outside fields",
              bool(cmp and cmp["relocation_qualified"]), sha(code))
        controls.append(dict(variant=variant, offset=len(data), length=len(code),
                             sha256=sha(code), comparison=cmp, relocations=alt["relocations"],
                             symbols=alt["symbols"], constants=alt["constants"], frame=alt["frame"]))
        data += code
    doc = dict(target_sha256=SHA, records=[row], parent=parent, controls=controls,
               locks={n:sha((ITEMS/n/"Cargo.lock").read_bytes()) for n in LOCKS})
    for name, content in [("bodies.bin",data),
                          ("census.json",json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if "--write" in sys.argv:
            p.write_bytes(content)
        require(p.read_bytes() == content if name.endswith(".bin") else
                stable_symbols(p.read_bytes()) == stable_symbols(content), name)
        print(name, sha(p.read_bytes()))
    print("PASS two builds, four Rust tests, 1038 fixed-byte mutations, 29 redirects, six table changes")


if __name__ == "__main__":
    main()
