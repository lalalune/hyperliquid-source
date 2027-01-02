"""RE-001, issue 3929. Offline comparison of both global context initializers."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-genesis-account-cleanup")
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "closures.bin", HERE / "records.json"
# closure, LSDA, Once vtable, context global, unwrap message, FFI slots and callees
CASES = {
    "0.31.1": (0x5c4e0c0, 0x3fdbf0, 0x64c1d28, 0x64fff48, 0x944ff6,
               [0x64ec4b8, 0x64ec4c0, 0x64ec4c8, 0x64ec4d0],
               [0x63399c0, 0x6339a50, 0x6339a10, 0x6339ad0]),
    "0.30.0": (0x5c4e240, 0x3fdc04, 0x64c1de8, 0x64fff50, 0x94502c,
               [0x64ec4a8, 0x64ec4b0, 0x64ec4d8, 0x64ec4e0],
               [0x632b2f0, 0x632b380, 0x632b340, 0x632b400]),
}
COMMON = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_mallocx": (0x64df590, 0x63577f0),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "6option13unwrap_failed": (0x64df830, 0x1680c10),
    "18handle_alloc_error": (0x64df490, 0x141e251),
    "6result13unwrap_failed": (0x64df6a0, 0x1680c30),
}


def relocs(obj, sec):
    block = obj.get_section_by_name(".rela" + sec.name)
    table = obj.get_section(block["sh_link"])
    for r in block.iter_relocations():
        sym = table.get_symbol(r["r_info_sym"])
        yield r, sym


def build(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "-j4", "--target-dir", out,
                    "--", "-Csave-temps", "-Clinker=true"], check=True)
    found = {}
    for path in (out / "release/deps").glob("context_pair-*.secp256k1-*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        symbols = list(obj.get_section_by_name(".symtab").iter_symbols())
        for sym in symbols:
            if not sym.name.startswith("_ZN3std4sync4once4Once9call_once28_"):
                continue
            sec = obj.get_section(sym["st_shndx"])
            if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == 312):
                raise AssertionError()
            first = next(relocs(obj, sec))[1].name
            version = {"rustsecp256k1_v0_11_context_preallocated_size": "0.31.1",
                       "rustsecp256k1_v0_10_0_context_preallocated_size": "0.30.0"}[first]
            if not (version not in found):
                raise AssertionError()
            found[version] = obj, sym, sec, symbols
    if not (found.keys() == CASES.keys()):
        raise AssertionError()
    return found


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    links = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return image[off:off+size]

    resume = 0x63f0a50
    slot = prior.target(prior.insns(read(resume, 6), resume)[0])
    plt = elf.get_section_by_name(".rela.plt")
    if not ([elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    print("Linux x86-64 #115", prior.SHA)
    built = build(out)
    blob, rows = bytearray(), []
    for version, (a, lsda, vt, state, msg, slots, functions) in CASES.items():
        obj, sym, sec, symbols = built[version]
        raw = sec.data()
        body = read(a, 312)
        if not ((fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (a+312, lsda, ".text")):
            raise AssertionError()
        table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        if not (len(table) == 20):
            raise AssertionError()
        exception = read(lsda, 20)
        bss = elf.get_section_by_name(".bss")
        if not (bss["sh_addr"] <= state <= bss["sh_addr"] + bss.data_size - 8 and state not in links):
            raise AssertionError()
        if not (links[vt+32] == a and links[vt+24] == a+320):
            raise AssertionError()
        if not (read(vt, 24) == struct.pack("<QQQ", 0, 8, 8)):
            raise AssertionError()
        # Cross-check the compiler's sibling FnOnce shim and its direct edge.
        shim, = [s for s in symbols if "vtable.shim" in s.name and s["st_size"] == 18]
        thunk = obj.get_section(shim["st_shndx"])
        (edge, dest), = relocs(obj, thunk)
        if not (dest.name == sym.name and (edge["r_offset"], edge["r_info_type"], edge["r_addend"]) == (12, 4, -4)):
            raise AssertionError()
        if not (fdes[a+320]["end"] == a+338):
            raise AssertionError()
        shim_body = read(a+320, 18)
        if not (shim_body[:12] == thunk.data()[:12] and shim_body[16:] == thunk.data()[16:]):
            raise AssertionError()
        if not (a+336 + struct.unpack_from("<i", shim_body, 12)[0] == a):
            raise AssertionError()
        vtable, = [obj.get_section(s["st_shndx"]) for s in symbols if s["st_size"] == 40 and s.name.startswith("anon.")]
        if not (vtable.data() == read(vt, 40)):
            raise AssertionError()
        if not ([(r["r_offset"], s.name) for r, s in relocs(obj, vtable)] == [(24, shim.name), (32, sym.name)]):
            raise AssertionError()
        newer = version == "0.31.1"
        prefix = "rustsecp256k1_v0_" + ("11" if newer else "10_0") + "_context_preallocated_"
        calls = dict(COMMON)
        for suffix, slot, fun in zip(["size", "create", "clone_size", "destroy"], slots, functions, strict=True):
            calls[prefix + suffix] = slot, fun
        path = b"/z_vendor/secp256k1" + (b"" if newer else b"-0.30.0") + b"/src/context.rs"
        locations = {0xc5: (vt+40, b"/library/std/src/sync/once.rs", 159, 50),
                     0xee: (vt+168, path, 201 if newer else 211, 73),
                     0x113: (vt+96, path, 168 if newer else 178, 73)}
        fields = []
        for r, target in relocs(obj, sec):
            off, kind = r["r_offset"], r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            entry = dict(offset=off, width=4, kind=kind, addend=-4)
            name = target.name
            if kind == 9:
                key, = [k for k in calls if name.endswith(k)]
                d, callee = calls[key]
                if not (links[d] == callee):
                    raise AssertionError()
                entry["callee"] = callee
            elif kind == 4:
                if not (name == "_Unwind_Resume"):
                    raise AssertionError()
                d = resume
            else:
                if not (kind == 2):
                    raise AssertionError()
                data = obj.get_section(target["st_shndx"])
                name = name or data.name
                if "GlobalContext" in name:
                    if not ("7CONTEXT" in name and target["st_size"] == 8 and data["sh_type"] == "SHT_NOBITS"):
                        raise AssertionError()
                    d = state
                elif off in locations:
                    d, suffix, line, column = locations[off]
                    length, y, x = struct.unpack("<QII", read(d+8, 16))
                    if not ((y, x) == (line, column) == struct.unpack_from("<II", data.data(), 16)):
                        raise AssertionError()
                    if not (read(links[d], length).endswith(suffix)):
                        raise AssertionError()
                    (loc, file), = relocs(obj, data)
                    start = file["st_value"] + loc["r_addend"]
                    size = struct.unpack_from("<Q", data.data(), 8)[0]
                    source = obj.get_section(file["st_shndx"]).data()[start:start+size]
                    expect = suffix if off == 0xc5 else f"/secp256k1-{version}/src/context.rs".encode()
                    if not (source.endswith(expect)):
                        raise AssertionError()
                    entry["location"] = [suffix.decode(), y, x]
                elif off in (0xe0, 0x105):
                    d = msg
                    if not (data.data() == read(d, 43) == b"called `Result::unwrap()` on an `Err` value"):
                        raise AssertionError()
                else:
                    if not (off in (0xe7, 0x10c)):
                        raise AssertionError()
                    d = vt+64
                    if not (data.data() == read(d, 32) and links[d+24] == a-32):
                        raise AssertionError()
                    (_, fmt), = relocs(obj, data)
                    if not ("LayoutError" in obj.get_section(fmt["st_shndx"]).name):
                        raise AssertionError()
                    if not (read(a-32+18+struct.unpack("<i", read(a-32+14, 4))[0], 11) == b"LayoutError"):
                        raise AssertionError()
            fields.append(dict(entry, symbol=name, destination=d))
        if not (len(fields) == 24):
            raise AssertionError()
        metrics = check(a, raw, fields, table, body, exception)
        print(version, hex(a), hex(a+312), hex(vt), hex(state), table.hex(), sha(raw))
        print(metrics)
        for off, reason in [(0, "instruction"), (None, "extent"), (-1, "exception table")] + [
                (field["offset"], "destination") for field in fields]:
            bad, bad_table = bytearray(body), bytearray(exception)
            if off is None:
                bad.pop()
            elif off == -1:
                bad_table[0] ^= 1
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                if not (str(e) == reason):
                    raise AssertionError()
            else:
                raise AssertionError(("mutation accepted", off))
        print("rejected opcode, short extent, LSDA and all 24 destination mutations")
        rows.append(dict(start=a, end=a+312, version=version, vtable=vt, shim=a+320, context=state,
                         lsda=lsda, exception_table=exception.hex(), source_offset=len(blob),
                         target_body_sha256=sha(body), source_body_sha256=sha(raw), symbol=sym.name,
                         comparison=metrics, relocations=fields))
        blob += raw
    # Identical pre-link text must not let the other object pass as this instance.
    if not (rows[0]["symbol"] != rows[1]["symbol"]):
        raise AssertionError()
    for row, other in (rows, rows[::-1]):
        a = row["start"]
        try:
            check(a, blob[:312], other["relocations"], table, read(a, 312), read(row["lsda"], 20))
        except AssertionError as e:
            if not (str(e) == "destination"):
                raise AssertionError()
        else:
            raise AssertionError("swapped versions accepted")
    print("both cross-version substitutions rejected")
    return blob, dict(target_sha256=prior.SHA, records=rows)
def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-secp-global-context-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"secp256k1 {row['version']} GlobalContext Once::call_once closure ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO secp256k1 global-context",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, Once table and shim call, equal-size closure symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
