"""RE-010 #3912. Compare the twenty #115 multisig typed recovery functions."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/"RE-010-i3912-multisig-payload-match"))
from verify import model, require, RUST, sha, compare, place, BytesIO, ELFFile
from fde_extents import uleb
from cases import cases, SLOTS, COPY, RESUME, RESERVE, DROP, CONVERT

TARGET = "x86_64-unknown-linux-gnu"
DEPS = ROOT/"work/action-wire-115/domain-proof/target"
LOCKED = ROOT/"research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1"
CURVE = ["-Cembed-bitcode=yes", "--crate-type=rlib"]
FLAGS = ["--extern", "curve=libcurve.rlib", "-Csave-temps", "-Clto=thin", "-Ccodegen-units=16"]
# Distinct PC-relative references in addition to the payload-specific digest and table.
EDGES = {
    0x52: (9, "5curve5curve17h", 0x64e0ad8),
    0x124: (4, "7reserve21do_reserve_and_handle", RESERVE),
    0x13d: (9, "memcpy", COPY),
    0x163: (4, "eip712..Eip712Error", DROP),
    0x199: (4, "anyhow..Error$GT$4from", CONVERT),
    0x1c0: (2, "fmt..Debug$GT$3fmt", 0x16a22a0),
    0x1e3: (9, "fmt5write", 0x64df6f0),
    0x210: (9, "result13unwrap_failed", 0x64df6a0),
    0x22c: (9, "_rjem_sdallocx", 0x64df4a0),
    0x236: (4, "eip712..Eip712Error", DROP),
    0x23e: (4, "_Unwind_Resume", RESUME),
    0x244: (9, "panic_in_cleanup", 0x64df4c0),
}
DATA = {0xce: 0x47b812, 0xdd: 0x47b89e, 0xec: 0x47b851, 0xfb: 0x47b877, 0x10a: 0x47b837,
        0x1cc: 0x6493700, 0x1d3: 0x443e54, 0x1f2: 0x7db90e, 0x1f9: 0x6493748, 0x200: 0x6493730}
VTABLES = {0x6493700: {0: ("drop_in_place$LT$alloc..string..String", 0x46ec7c0),
                       24: ("write_str", 0x4592e40), 32: ("write_char", 0x4592d30),
                       40: ("write_fmt", 0x44dcd70)},
           0x6493748: {24: ("ErrorNtB5_5Debug3fmt", 0x4592ab0)}}


def read(img, addr, size):
    pos = img.offset(addr)
    return img.blob[pos:pos+size]


def span(img, addr):
    return read(img, addr, img.exact_fde(addr)[1]-addr)


def destination(body, addr, off):
    return addr + off + 4 + struct.unpack_from("<i", body, off)[0]


def inputs(img):
    rows = []
    for group in ("fixed", "owned"):
        parent = HERE.parent/f"RE-010-i3912-payload-{group}-checks"/"records.json"
        doc = json.loads(parent.read_bytes())
        require(doc["target_sha256"] == model.SHA256 and len(doc["records"]) == 10, "input records")
        for r in doc["records"]:
            receiver, start = r["start"], r["child"]
            caller, body = span(img, receiver), span(img, start)
            edge, = [f for f in r["relocations"] if f["destination"] == start]
            off = edge["offset"]
            require(img.relative()[r["slot"]] == receiver and sha(caller) == r["target_body_sha256"]
                    and caller[off-1] == 0xe8 and destination(caller, receiver, off) == start,
                    "receiver binding")
            require(len(body) == 584 and sha(body) == r["child_sha256"] and
                    destination(body, start, 29) == r["wrapper"], "recovery extent or digest")
            rows.append(dict(index=r["index"], action=r["action"], receiver=receiver,
                             start=start, end=start+len(body), wrapper=r["wrapper"],
                             wrapper_sha256=sha(span(img, r["wrapper"]))))
    for key in ("receiver", "index", "start", "wrapper"):
        require(len({r[key] for r in rows}) == 20, key)
    _, fdes = model.eh_frame_records(img.blob, img.sections)
    wanted = {r["start"] for r in rows}
    by_start = {f["start"]: f for f in fdes if f["start"] in wanted}
    for j, row in enumerate(sorted(rows, key=lambda r: r["start"])):
        fde = by_start[row["start"]]
        require(fde["end"] == row["end"] and fde["lsda"], "FDE end and LSDA")
        row.update(lsda=fde["lsda"], table=0x7d842c+j*24)
    return sorted(rows, key=lambda r: r["index"])


def edges(img):
    target = ELFFile(BytesIO(img.blob))
    for name, slot, symbol, kind in [(".rela.plt", 0x64ee178, "_Unwind_Resume", 7),
                                     (".rela.dyn", COPY, "memcpy", 6)]:
        rel = target.get_section_by_name(name)
        symbols = target.get_section(rel["sh_link"])
        r, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
        require(r["r_info_type"] == kind and symbols.get_symbol(r["r_info_sym"]).name == symbol,
                "import binding")
    thunk = read(img, RESUME, 6)
    require(thunk[:2] == b"\xff\x25" and destination(thunk, RESUME, 2) == 0x64ee178, "resume PLT")
    result = {}
    for _, (_, _, addr) in EDGES.items():
        if addr not in (RESUME, COPY):
            callee = SLOTS.get(addr, addr)
            if addr in SLOTS:
                require(img.relative()[addr] == callee, "relative call")
            result[addr] = dict(callee=callee, sha256=sha(span(img, callee)))
    return result


def relocs(elf, section, only=None):
    table = elf.get_section_by_name(".rela"+section.name)
    if table is not None:
        symbols = elf.get_section(table["sh_link"])
        for r in table.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            if only and only not in sym.name:
                continue
            require(sym["st_value"] == 0, "symbol base")
            local = None if sym["st_shndx"] == "SHN_UNDEF" else elf.get_section(sym["st_shndx"])
            yield (r["r_offset"], r["r_info_type"], sym.name or local.name, local, r["r_addend"])


def linked_symbol(elf, name, kind):
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = elf.get_section(sym["st_shndx"])
    pos, size = sym["st_value"]-sec["sh_addr"], sym["st_size"]
    require(sym["st_info"]["type"] == kind and 0 <= pos < pos+size <= sec["sh_size"], "linked range")
    return sym["st_value"], sec.data()[pos:pos+size]


def data_at(img, elf, linked, name, local, dest):
    links = []
    if local is None:
        _, raw = linked_symbol(linked, name, "STT_OBJECT")
    else:
        raw = local.data()
        links = list(relocs(elf, local))
    require(raw and raw == read(img, dest, len(raw)), ("data", hex(dest)))
    if dest == 0x6493730:
        (off, kind, _, section, addend), = links
        require((off, kind) == (0, 1) and len(raw) == 24, "location")
        length = struct.unpack_from("<Q", raw, 8)[0]
        require(img.location(dest, img.relative()) == ("library/alloc/src/string.rs", 2916, 14)
                and section.data()[addend:addend+length] == read(img, img.relative()[dest], length),
                "alloc source location")
        return dict(location=img.location(dest, img.relative()), address=img.relative()[dest])
    expected = VTABLES.get(dest, {})
    require([link[0] for link in links] == list(expected), "vtable slots")
    pointers = []
    for off, kind, sym, _, addend in links:
        part, target = expected[off]
        require(part in sym and kind == 1 and addend == 0 and
                img.relative()[dest+off] == target, ("vtable binding", sym))
        pointers.append(dict(offset=off, symbol=sym, address=target, sha256=sha(span(img, target))))
    return dict(raw_hex=raw.hex(), pointers=pointers)


def inspect_table(img, elf, section, local, row):
    table, start = row["table"], row["start"]
    require(local.name == ".rodata."+section.name[6:] and local.data() == bytes(24), "table source")
    raw = bytearray(24)
    offsets = []
    for off, kind, name, _, addend in relocs(elf, local):
        arm = addend-off
        require(kind == 2 and name == section.name and off == 4*len(offsets)
                and 0 <= arm < 584, "table field")
        offsets.append(arm)
        struct.pack_into("<i", raw, off, start+arm-table)
    target = read(img, table, 24)
    require(len(set(offsets)) == len(offsets) == 6 and raw == target, "table placement")
    for j in range(6):
        raw[j*4] ^= 1
        require(raw != target, "table mutation")
        raw[j*4] ^= 1
    return dict(offsets=offsets, target_hex=target.hex())


def unwind(img, elf, name, row):
    raw = elf.get_section_by_name(".gcc_except_table."+name).data()
    require(len(raw) == 48 and raw == read(img, row["lsda"], len(raw))
            and raw[:5] == bytes.fromhex("ff9b290122"), "LSDA bytes")
    pos, end = 5, 5+raw[4]
    pads = {}
    sites = {0x123: 0x216, 0x1e1: 0x216, 0x20e: 0x216, 0x235: 0x242}
    while pos < end:
        start, pos = uleb(raw, pos, end)
        length, pos = uleb(raw, pos, end)
        landing, pos = uleb(raw, pos, end)
        action, pos = uleb(raw, pos, end)
        for site in sites:
            if start <= site < start+length:
                require(site not in pads and action == int(site == 0x235), "cleanup action")
                pads[site] = landing
    require(pads == sites, "landing pads")
    row.update(lsda_hex=raw.hex(), pads=pads)


def recoveries(elf):
    result = {}
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        if "typed7recover17h" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
            continue
        section = elf.get_section(sym["st_shndx"])
        require(section.name == ".text."+sym.name and sym["st_value"] == 0 and
                sym["st_size"] == section["sh_size"] == 584, "object function")
        refs = list(relocs(elf, section))
        off, kind, name, wrapper, addend = refs[0]
        require((off, kind, addend) == (29, 4, -4) and "13encode_eip71217h" in name, "digest thunk")
        # Synthetic thunk passes the const-generic Action index as the first
        # non-sret argument immediately before its call to curve::reply.
        field, = [p for p, k, n, _, a in relocs(elf, wrapper, "5curve5reply17h")
                  if "5curve5reply17h" in n and k == 9 and a == -4]
        code = wrapper.data()
        require(code[field-7] == 0xbe and code[field-2:field] == b"\xff\x15", "index load")
        index = struct.unpack_from("<I", code, field-6)[0]
        require(index not in result, "duplicate Action index")
        result[index] = (sym.name, section, refs)
    require(len(result) == 20, "recovery count")
    return result


def measure(img, elf, linked, repeat, row, entry, shared):
    name, section, refs = entry
    start = row["start"]
    body, target = section.data(), span(img, start)
    linked_addr, executed = linked_symbol(linked, name, "STT_FUNC")
    require(executed == linked_symbol(repeat, name, "STT_FUNC")[1], "repeat linked function")
    require([r[0] for r in refs] == sorted(set(EDGES) | set(DATA) | {29, 184}), "RELA offsets")
    fields = []
    for off, kind, symbol, local, addend in refs:
        require(addend == -4, "RELA addend")
        if off == 29:
            dest = row["wrapper"]
            require(kind == 4 and "13encode_eip712" in symbol, "digest wrapper")
        elif off == 184:
            dest = row["table"]
            require(kind == 2, "table kind")
            row["jump"] = inspect_table(img, elf, section, local, row)
        elif off in DATA:
            dest = DATA[off]
            require(kind == 2, "data kind")
            data = data_at(img, elf, linked, symbol, local, dest)
            require(shared.setdefault(dest, data) == data, "shared literal or vtable")
            if local is None:
                require(destination(executed, linked_addr, off) ==
                        linked_symbol(linked, symbol, "STT_OBJECT")[0], "linked literal")
        else:
            k, part, dest = EDGES[off]
            require(k == kind and part in symbol, ("call or adapter", off, symbol))
        require(destination(target, start, off) == dest, ("target binding", row["index"], off))
        fields.append(dict(offset=off, width=4, kind=kind, symbol=symbol, addend=addend,
                           destination=dest))
    check = compare(body, target, fields)
    require(check["relocation_qualified"] and place(body, start, fields) == target, "placement")
    require(compare(body, executed, fields)["relocation_qualified"], "linked function")
    unwind(img, elf, name, row)
    mask = {f["offset"]+j for f in fields for j in range(4)}
    for j in set(range(len(body))) - mask:
        changed = bytearray(body)
        changed[j] ^= 1
        require(not compare(changed, target, fields)["relocation_qualified"], "accepted mutation")
    for j, field in enumerate(fields):
        shifted = fields.copy()
        shifted[j] = dict(field, destination=field["destination"]+1)
        require(place(body, start, shifted) != target, "shifted binding")
    try:
        compare(body[:-1], target, fields)
    except ValueError:
        pass
    else:
        raise ValueError("accepted truncation")
    print(f"{row['index']:2} {row['receiver']:#x} -> {start:#x} -> {row['wrapper']:#x} "
          f"{check['raw_equal_bytes']}/584 raw, {len(fields)} RELA, 584 placed")
    row.update(symbol=name, source_body_sha256=sha(body), target_body_sha256=sha(target),
               target_hex=target.hex(), relocations=fields, comparison=check)
    return body


def build(source):
    deps = DEPS/TARGET/"release/deps"
    args = ["--target", TARGET, "-L", "dependency="+str(deps),
            "-L", "dependency="+str(DEPS/"release/deps")]
    for name in ("ethers_core", "tikv_jemallocator", "anyhow", "hex", "serde_json"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        (path/"wallet.rs").write_text(source, encoding="utf-8")
        (path/"curve.rs").write_bytes((HERE/"curve.rs").read_bytes())
        subprocess.run(RUST+args+CURVE+["curve.rs"], cwd=path, check=True)
        subprocess.run(RUST+args+FLAGS+["wallet.rs"], cwd=path, check=True)
        obj, = [data for file in path.glob("wallet.wallet.*.rcgu.o")
                if b".text._ZN6wallet5typed7recover17h" in (data := file.read_bytes())]
        return obj, (path/"wallet").read_bytes(), subprocess.check_output(["./wallet"], cwd=path)


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: "+TARGET in compiler, "compiler")
    print(compiler.strip())
    img = model.load_image()
    print("Linux x86-64 #115", model.SHA256)
    rows = inputs(img)
    bindings = edges(img)
    calls = "".join(f"run::<{r['index']}>(mode);" for r in rows)
    source = (HERE/"wallet.rs").read_text(encoding="utf-8").replace("// CASES", calls)
    obj, binary, output = build(source)
    obj2, binary2, output2 = build(source)
    require((obj, output) == (obj2, output2), "repeat build")
    elf = ELFFile(BytesIO(obj))
    linked, repeat = ELFFile(BytesIO(binary)), ELFFile(BytesIO(binary2))
    functions = recoveries(elf)
    shared, raw = {}, bytearray()
    for row in rows:
        row["source_offset"] = len(raw)
        raw.extend(measure(img, elf, linked, repeat, row, functions[row["index"]], shared))
    require(cases(img, rows) == output, "Rust and static replay")
    print("Two identical recovery objects, 260 matching Rust results per build", sha(output))
    # The same Rust behavior can be achieved with the wrong error drop ABI.
    alternate = source.replace("#[no_mangle]", "#[cfg(any())]\n    #[no_mangle]")
    other, _, other_output = build(alternate)
    rejected = [s.data() for s in ELFFile(BytesIO(other)).iter_sections()
                if s.name.startswith(".text._ZN6wallet5typed7recover17h")]
    require(len(rejected) == 20 and len(set(rejected)) == 1 and len(rejected[0]) == 602
            and output == other_output, "destructor ABI control")
    print("Rejected the 602-byte build without the destructor address despite 260 equal results")
    total = sum(r["comparison"]["raw_equal_bytes"] for r in rows)
    unmasked = sum(r["comparison"]["non_relocation_bytes"] for r in rows)
    count = sum(len(r["relocations"]) for r in rows)
    require(len(raw) == 11680 and unmasked == 9760 and count == 480, "family extent")
    print(f"20 FDEs, {total}/11680 raw, {unmasked}/{unmasked} unmasked, 11680/11680 placed")
    print("120 jump entries, 960 LSDA bytes and 10 shared data objects checked")
    print("Rejected 9760 body mutations, 480 shifted bindings, 120 table mutations and 20 truncations")
    doc = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST, curve_flags=CURVE,
               flags=FLAGS, lock_sha256=sha((LOCKED/"Cargo.lock").read_bytes()),
               object_sha256=sha(obj), generated_rust_sha256=sha(source.encode()),
               rejected=dict(source_sha256=sha(alternate.encode()), object_sha256=sha(other),
                             count=len(rejected), body_hex=rejected[0].hex()),
               replay_sha256=sha(output), bindings=bindings, data=shared, records=rows)
    return {"records.json": json.dumps(doc, indent=2)+"\n", "rebuilt.hex": raw.hex()+"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for filename, text in run().items():
        if args.write:
            (HERE / filename).write_text(text, encoding="utf-8")
        require((HERE / filename).read_text(encoding="utf-8") == text, "stale " + filename)
        print(filename, sha(text.encode()))
