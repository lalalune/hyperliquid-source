"""RE-001 static invalid-transaction to RPC error comparison for #115."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

A, END, LSDA = 0x5bd74a0, 0x5bd79af, 0x3fcb84
BIN, DOC = HERE / "convert.bin", HERE / "comparison.json"
JUMP, WRITE, DISPLAY = 0x940dc0, 0x64bec48, 0x64ec250
FREE, ALLOC, FAIL = 0x64df4a0, 0x64df480, 0x64df490
ERROR, PANIC, DEBUG, SITE, UNWRAP = 0x64bebe8, 0x940fe1, 0x64bec90, 0x64bec78, 0x64df6a0
OUTDROP, INDROP, RESUME = 0x5bd79f0, 0x5bd7a40, 0x63f0a50
DEST = [JUMP, FREE, WRITE, DISPLAY, ALLOC, FAIL, WRITE, DISPLAY, ALLOC, ERROR, FREE, FREE,
        PANIC, DEBUG, SITE, UNWRAP, PANIC, DEBUG, SITE, UNWRAP, FAIL, OUTDROP, FREE, INDROP, RESUME]
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), ALLOC: ("_rjem_malloc", 0x6355830),
       FAIL: ("handle_alloc_error", 0x141e251), UNWRAP: ("unwrap_failed", 0x1680c30),
       DISPLAY: ("InvalidTransaction$u20$as$u20$core..fmt..Display", 0x5be0180)}


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    if not (fdes[A]["end"] == END and fdes[A]["lsda"] == LSDA):
        raise AssertionError()
    if not (fdes[0x2b93430]["end"] == 0x2b938b3):
        raise AssertionError()
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    if not (read(0x2b93583, 6).hex() == "ff155f429503" and links[0x64e77e8] == A):
        raise AssertionError()
    if not (links[ERROR] == OUTDROP and links[SITE] == 0x4313e9):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in
               (out / "obj").glob("convert.convert.*.rcgu.o")]
    obj, = [o for o in objects if o.get_section_by_name(".text.convert")]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name("convert")
    raw = obj.get_section(sym["st_shndx"]).data()
    if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == END-A):
        raise AssertionError()
    table = obj.get_section_by_name(".gcc_except_table.convert").data()
    if not (len(table) == 52):
        raise AssertionError()
    rels = obj.get_section_by_name(".rela.text.convert")
    syms = obj.get_section(rels["sh_link"])
    fields, data, helpers = [], {}, {}
    for r, dest in zip(rels.iter_relocations(), DEST, strict=True):
        symbol = syms.get_symbol(r["r_info_sym"])
        name = symbol.name or obj.get_section(symbol["st_shndx"]).name
        k = r["r_info_type"]
        if not (r["r_addend"] == -4):
            raise AssertionError()
        field = dict(offset=r["r_offset"], width=4, kind=k, addend=-4, symbol=name, destination=dest)
        if dest in GOT:
            hint, target = GOT[dest]
            if not (k == 9 and hint in name and links[dest] == target):
                raise AssertionError()
            field["relative_addend"] = target
        elif dest in [OUTDROP, INDROP, RESUME]:
            if not (k == 4):
                raise AssertionError()
            if dest == RESUME:
                if not (name == "_Unwind_Resume"):
                    raise AssertionError()
            else:
                key = "convert..Error" if dest == OUTDROP else "revm_context_interface..result..InvalidTransaction"
                if not (key in name):
                    raise AssertionError()
                helper = obj.get_section(symbol["st_shndx"]).data()
                helpers[hex(dest)] = dict(source_length=len(helper), target_length=fdes[dest]["end"]-dest,
                                          source_sha256=sha(helper))
                if dest == INDROP:
                    if not (helper == (HERE.parent / "RE-001-node115-revm-invalid-drop/invalid.bin").read_bytes()):
                        raise AssertionError()
        else:
            if not (k == 2 and symbol["st_value"] == 0):
                raise AssertionError()
            if dest == JUMP:
                if not (name == ".rodata.convert"):
                    raise AssertionError()
            else:
                literal = obj.get_section(symbol["st_shndx"]).data()
                if not (len(literal) == {ERROR: 24, WRITE: 48, PANIC: 55, SITE: 24, DEBUG: 32}[dest]):
                    raise AssertionError()
                if not (read(dest, len(literal)) == literal):
                    raise AssertionError()
                data[hex(dest)] = literal.hex()
        fields.append(field)
    entries = []
    jrels = obj.get_section_by_name(".rela.rodata.convert")
    if not (obj.get_section_by_name(".rodata.convert").data_size == 33*4):
        raise AssertionError()
    for i, r in enumerate(jrels.iter_relocations()):
        branch = syms.get_symbol(r["r_info_sym"])
        if not (branch["st_shndx"] == sym["st_shndx"] and branch["st_value"] == 0):
            raise AssertionError()
        if not (r["r_info_type"] == 2 and r["r_offset"] == 4*i):
            raise AssertionError()
        entries.append(A + r["r_addend"] - 4*i)
    if not (len(entries) == 33 and all(A <= t < END for t in entries)):
        raise AssertionError()

    def dispatch(blob):
        if not ([JUMP+d for d in struct.unpack("<33i", blob)] == entries):
            raise AssertionError("dispatch")

    jumps = read(JUMP, 132)
    dispatch(jumps)
    native = read(A, END-A)
    lsda = read(LSDA, len(table))
    metrics = check(A, raw, fields, table, native, lsda)
    print(prior.SHA, hex(A), hex(END), sha(raw))
    print(metrics)
    print("dispatch", len(entries), "LSDA", len(table), table.hex())
    print("uncredited helpers", helpers)
    for off, why in [(0, "instruction"), (None, "extent"), (-1, "exception table")]+[
            (r["offset"], "destination") for r in fields]:
        bad, bad_table = bytearray(native), bytearray(lsda)
        if off is None:
            bad.pop()
        elif off == -1:
            bad_table[4] ^= 1
        else:
            bad[off] ^= 1
        try:
            check(A, raw, fields, table, bad, bad_table)
        except AssertionError as e:
            if not (str(e) == why):
                raise AssertionError()
        else:
            raise AssertionError("accepted corruption")
    for idx in [0, 6, 31, 32]:
        bad = bytearray(jumps)
        bad[4*idx] ^= 1
        try:
            dispatch(bad)
        except AssertionError as e:
            if not (str(e) == "dispatch"):
                raise AssertionError()
        else:
            raise AssertionError("accepted table mutation")
    print("rejected opcode, truncation, LSDA,", len(fields), "destinations, jump entries 0/6/31/32")
    return raw, dict(target_sha256=prior.SHA, start=A, end=END, target_body_sha256=sha(native),
                     source_body_sha256=sha(raw), symbol=sym.name, comparison=metrics, relocations=fields,
                     jump_targets=entries, lsda=table.hex(), raw_data=data, uncredited_helpers=helpers)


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
    w = dict(id="node115-revm-tx-conversion-5bd74a0", component="foundation", dependency="vendored-crates",
             target="node115", start=A, end=END, target_body_sha256=doc["target_body_sha256"],
             label="REVM InvalidTransaction to RPC error conversion, output layout probe (0x5bd74a0)",
             evidence=str(DOC), source_kind="independent Rust converter using revm-context-interface 41.0.0",
             source=dict(path=str(BIN), encoding="binary", length=len(raw), offset=0, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE, GOT caller and complete convert symbol",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    reg = load()
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < END and A < v["end"]]
    if mode == "--register":
        if not (hits in ([], [w])):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
