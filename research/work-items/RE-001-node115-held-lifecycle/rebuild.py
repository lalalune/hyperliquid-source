"""Rebuild the row snapshots and the held-identity TLS lifecycle with ThinLTO and Jemalloc."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = runpy.run_path(str(HERE.parent/"RE-001-node115-held-identity/compare.py"))
Object, compare, require = (PREV[k] for k in ("Object", "compare", "require"))
sha, read_va = PREV["sha"], PREV["read_va"]
MANIFEST = Path("research/work-items/RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches/harness/Cargo.toml")
TRIPLE = "x86_64-unknown-linux-gnu"
FLAGS = ["--edition=2024", "--crate-type=bin", "--crate-name=jem_held", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "relocation-model=pie", "-C", "codegen-units=16",
         "-C", "lto=thin", "-C", "save-temps=yes"]


def build(out):
    deps = out/"deps"
    env = dict(os.environ, CARGO_BUILD_JOBS="4")
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
                    "--target", TRIPLE, "--manifest-path", MANIFEST, "-p", "tikv-jemallocator",
                    "--target-dir", deps], cwd=ROOT, env=env, check=True)
    deps = deps/TRIPLE/"release/deps"
    rlib, = deps.glob("libtikv_jemallocator-*.rlib")
    thin = out/"thin"
    thin.mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}", "--extern",
                    f"tikv_jemallocator={rlib}", "--out-dir", thin, HERE.relative_to(ROOT)/"harness.rs"],
                   cwd=ROOT, check=True)
    return thin


def dynamic_symbols(image):
    secs = {s["name"]:s for s in PREV["sections"](image)}
    def contents(name):
        s = secs[name]
        return image[s["offset"]:s["offset"]+s["size"]]
    syms, names = contents(".dynsym"), contents(".dynstr")
    result = {}
    for sec in (".rela.dyn", ".rela.plt"):
        for slot, info, add in struct.iter_unpack("<QQq", contents(sec)):
            if info & 0xffffffff in (6, 7):
                n, = struct.unpack_from("<I", syms, (info >> 32)*24)
                require(add == 0 and slot not in result, "dynamic import")
                result[slot] = names[n:names.index(0,n)].decode()
    return result


def operand(image, links, imports, obj, sym, role, dest, kind):
    name = sym[0] or obj.secs[sym[2]]["name"]
    if role in ("memcpy", "atexit"):
        expected = "memcpy" if role == "memcpy" else "__cxa_thread_atexit_impl"
        require(kind == 9 and imports[dest] == name == expected, role)
    elif role in ("malloc", "dealloc", "capacity", "access", "borrow", "grow", "abort"):
        marker, va = {"malloc":("_rjem_malloc",0x6355830), "dealloc":("_rjem_sdallocx",0x635de30),
                      "capacity":("12handle_error",0x141e264), "access":("18panic_access_error",0x5c9d1c0),
                      "borrow":("30panic_already_mutably_borrowed",0x1680ba0), "grow":("8grow_one",0x5c8b620),
                      "abort":("5abort",0x5c9b050)}[role]
        require(kind == 9 and marker in name and links.get(dest) == va, role)
        return dict(target=hex(va))
    elif role == "unwind":
        raw = read_va(image, dest, 6)
        slot = dest+6+struct.unpack_from("<i", raw, 2)[0]
        require(kind == 4 and raw[:2] == b"\xff\x25" and imports[slot] == name == "_Unwind_Resume", role)
        return dict(plt_slot=hex(slot))
    elif role in ("snapshot_loc", "access_loc"):
        n, line, col = struct.unpack("<QII", read_va(image, dest+8, 16))
        path = read_va(image, links[dest], n).decode()
        want = ("base/src/lock_id.rs",115,74) if role == "snapshot_loc" else (PREV["STD_PATH"],479,25)
        require(kind == 2 and (path,line,col) == want, role)
        n, sl, sc = struct.unpack_from("<QII", obj.section(sym[2]),sym[3]+8)
        _, rtype, add, ref = next(r for r in obj.rels(sym[2]) if r[0] == sym[3])
        sp = obj.section(ref[2])[ref[3]+add:ref[3]+add+n].decode()
        require(rtype == 1 and ((sp,sl,sc) == want if role == "access_loc" else
                sp.endswith("lock_id/snapshot.rs")), "compiled snapshot Location")
        return dict(path=path, line=line, column=col, source_path=sp, source_line=sl, source_column=sc)
    elif role == "dso":
        require(kind == 2 and "__dso_handle" in name and links.get(dest) == 0x64efa20, role)
    elif role in ("fatal", "label"):
        expected = b"AccessError" if role == "label" else b"fatal runtime error: the System allocator may not use TLS with destructors, aborting\n"
        source = obj.section(sym[2])[sym[3]:sym[3]+len(expected)]
        require(kind == 2 and source == expected == read_va(image, dest, len(expected)), role)
        return dict(text=expected.decode())
    else:
        marker, va = {"enable":("3key6enable",0x5ca0e20), "stderr":("9write_fmt",0x5cad560),
                      "drop":("13drop_in_place",0x5c731f0)}[role]
        require(kind == 4 and marker in name and dest == va, role)
    return {}


def tls_field(image, tls, obj, s, name, value, add, kind):
    base = value-add
    require(kind == 23 and s[1] == 6 and "4list5DTORS" in name and base == -0x1150, "fallback TLS operand")
    initial = obj.symbol_bytes(s)
    require(initial == struct.pack("<4Q",0,0,8,0) == read_va(image,tls[3]+base+tls[6],32), "fallback TLS image")
    return dict(role="tls",symbol=name,tpoff=value,object_tpoff=base,initial_bytes=initial.hex())


def program_frames(image, f, obj, sym):
    eh_idx = obj.by_name[".eh_frame"]
    eh = obj.section(eh_idx)
    pos, = (off-8 for off, kind, add, target in obj.rels(eh_idx) if kind == 2 and add == 0
            and target[2] == sym[2] and target[3] == 0)
    length, back = struct.unpack_from("<II", eh, pos)
    source = eh[pos:pos+length+4]
    dst_len, = struct.unpack("<I", read_va(image, f["fde"],4))
    target = read_va(image, f["fde"],dst_len+4)
    have_cie = pos+4-back
    c_len, = struct.unpack_from("<I", eh, have_cie)
    c = eh[have_cie:have_cie+c_len+4]
    native_len, = struct.unpack("<I", read_va(image, f["cie"],4))
    native_c = read_va(image, f["cie"],native_len+4)
    require(source[12:17] == target[12:17] and source[16] in (0,4), "extent and LSDA augmentation")
    cfi = 17+source[16]
    shared = min(len(target), len(source))
    require(source[cfi:shared] == target[cfi:shared] and not any(source[shared:]+target[shared:]), "CFI program")
    return dict(fde_va=hex(f["fde"]), cie_va=hex(f["cie"]), target_fde=target.hex(), source_fde=source.hex(),
                source_cie=c.hex(), target_cie=native_c.hex(), lsda=hex(f["lsda"]) if f["lsda"] else None)


def run(out):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    _, frames, _ = PREV["fde_extents"](image)
    frames = {f["start"]:f for f in frames if f["section"] == ".text"}
    links, imports = PREV["relative_relocations"](image), dynamic_symbols(image)
    out.mkdir(exist_ok=True, parents=True)
    thin = build(out)
    objects = {}
    held_templates = []
    for p in sorted(thin.glob("jem_held.jem_held.*.rcgu.o")):
        obj = Object(p.read_bytes())
        for sym in obj.syms:
            if sym[1] == 6 and "4held4HELD" in sym[0] and sym[4] == 40:
                held_templates.append(obj.symbol_bytes(sym))
            if sym[1] == 2 and sym[4] == 243 and "LocalKey" in sym[0]:
                require("snapshot" not in objects, "ambiguous clone")
                objects["snapshot"] = obj, sym
            if sym[1] == 2 and sym[4] == 30 and "5eager7destroy" in sym[0]:
                require("destroy" not in objects, "ambiguous destructor")
                objects["destroy"] = obj, sym
            if sym[1] == 2 and sym[4] == 244 and "LocalKey" in sym[0]:
                objects[sym[0]] = obj, sym
    p, = thin.glob("jem_held.std-*.rcgu.o")
    std = Object(p.read_bytes())
    objects["register"] = std, std.function("destructors10linux_like8register")
    objects["access_fmt"] = std, std.function("11AccessErrorNtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt")
    aliases = []
    for name, (obj, sym) in objects.items():
        if "LocalKey" in name:
            fields = [dict(offset=o,kind=k,addend=a,width=4) for o,k,a,_ in obj.rels(sym[2])]
            result = compare(obj.symbol_bytes(sym),read_va(image,0x15d3ff0,244),fields)
            require(result["relocation_qualified"], "unresolved lookup alias")
            aliases.append(dict(symbol=name, source=sha(obj.symbol_bytes(sym)), comparison=result))
    require(len(aliases) == 2, "two distinct LocalKey::with source specializations")
    roles = ["capacity","malloc","memcpy","snapshot_loc","borrow","access_loc","access","unwind"]
    registrar = ["atexit","dso","atexit","tls","tls","enable","tls","tls","tls","grow","tls",
                 "tls","tls","fatal","stderr","drop","abort","tls","unwind"]
    data = bytearray()
    records = []
    # The registrar's fallback registry is a second, separately initialized TLS object.
    # Reuse the observed layout and PT_TLS geometry of the earlier registration and held-key packets.
    phoff, = struct.unpack_from("<Q", image, 32)
    phsize, phnum = struct.unpack_from("<HH", image, 54)
    tls, = (h for i in range(phnum) if (h := struct.unpack_from("<IIQQQQQQ", image, phoff+i*phsize))[0] == 7)
    require(tls[6] == 0x1180 and tls[7] == 16 and tls[5] >= 80, "PT_TLS geometry")
    require(held_templates == [read_va(image,tls[3],40)] == [struct.pack("<5Q",0,0,8,0,0)], "held-key template")
    for role, va, names in [("snapshot",0x15d3300,roles),("snapshot",0x476a290,roles),("destroy",0x15b6ca0,["dealloc"]),
                            ("access_fmt",0x5ca9930,["label"]),("register",0x5ca0d20,registrar)]:
        obj, sym = objects[role]
        body = obj.symbol_bytes(sym)
        frame = frames[va]
        target = read_va(image, va, frame["end"]-va)
        require(len(body) == len(target), "function extent")
        rels, edges, mask = [], [], set()
        for (off,k,add,s), edge in zip(obj.rels(sym[2]), names, strict=True):
            require(body[off:off+4] == bytes(4) and len(set(range(off,off+4))-mask)==4, "empty disjoint RELA field")
            mask.update(range(off,off+4))
            value, = struct.unpack_from("<i",target,off)
            name = s[0] or obj.secs[s[2]]["name"]
            rec = dict(offset=off,kind=k,addend=add,width=4)
            if edge == "tls":
                edges.append(tls_field(image,tls,obj,s,name,value,add,k))
            else:
                dst = va+off+value-add
                edges.append(dict(role=edge,symbol=name,destination=hex(dst),**operand(image,links,imports,obj,s,edge,dst,k)))
            rels.append(rec)
        mismatches = [i for i,(s,t) in enumerate(zip(body,target)) if s!=t]
        require(all(i in mask for i in mismatches), "off-mask body difference")
        if role != "register":
            require(compare(body,target,rels)["relocation_qualified"], "catalogue comparator")
        controls = []
        if role == "snapshot":
            off = body.index(bytes.fromhex("4c6bfd38"))+3
            changed = bytearray(target)
            changed[off] = 48
            require(compare(body,changed,rels)["non_relocation_difference_offsets"] == [off], "clone stride control")
            controls.append(dict(change="56 to 48 in allocation/copy size",offset=off))
        elif role == "register":
            off,k,add,s = next(r for r in obj.rels(sym[2]) if r[1] == 23)
            value, = struct.unpack_from("<i",target,off)
            try:
                tls_field(image,tls,obj,s,s[0],value+8,add,k)
            except ValueError as exc:
                require(str(exc) == "fallback TLS operand", "unexpected TLS control failure")
            else:
                raise ValueError("adjacent TLS object accepted")
            controls.append(dict(change="TLS displacement increased by eight",offset=off))
        records.append(dict(controls=controls,role=role,start=va,end=frame["end"],symbol=sym[0],source_offset=len(data),
                            source_sha256=sha(body),target_sha256=sha(target),relocations=rels,bindings=edges,
                            raw_equal=len(body)-len(mismatches),raw_differences=mismatches,
                            comparable=len(body)-len(mask), cfi=program_frames(image,frame,obj,sym)))
        data.extend(body)
    result = dict(target_sha256=sha(image),rustc=subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).splitlines(),
                  flags=FLAGS,lock_sha256=sha((ROOT/MANIFEST.with_name("Cargo.lock")).read_bytes()),
                  sources_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [HERE/"harness.rs",
                  ROOT/"src/node115-base/src/lock_id/held.rs", ROOT/"src/node115-base/src/lock_id/snapshot.rs"]},
                  lookup_aliases=aliases,windows=records)
    (out/"bodies.bin").write_bytes(data)
    (out/"comparison.json").write_text(json.dumps(result,indent=2)+"\n", encoding="utf-8")
    for r in records:
        print(f'{r["role"]:10} {r["start"]:#x} {r["raw_equal"]}/{r["end"]-r["start"]} raw; {r["comparable"]}/{r["comparable"]} outside source relocations')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    run(parser.parse_args().output.resolve())
