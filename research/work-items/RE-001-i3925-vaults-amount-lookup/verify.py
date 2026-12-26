"""RE-001 #3925. Verify the third address lookup, including every RELA destination."""
import argparse
import hashlib
import io
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import vaults_registry_i3925 as registry
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x369A210, 0x369A3C2
CELL, TABLE = 0x64FB8B0, 0x6468CE8
BODY, RECORD = HERE / "body.hex", HERE / "comparison.json"


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--lib", "--target-dir", tmp, "--", "--emit=obj"], cwd=HERE, check=True)
        obj, = (Path(tmp) / "release/deps").glob("vault_amount_lookup-*.o")
        return obj.read_bytes()


def inspect(raw, image):
    elf = ELFFile(io.BytesIO(raw))
    check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
    symtab = elf.get_section_by_name(".symtab")
    relative = image.relative()

    def data(addr, n):
        pos = image.offset(addr)
        return bytes(image.blob[pos:pos+n])

    def fixups(section):
        rela, = [s for s in elf.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL")
                 and elf.get_section(s["sh_info"]).name == section.name]
        check(rela["sh_type"] == "SHT_RELA" and elf.get_section(rela["sh_link"]).name == ".symtab",
              "relocation table")
        for r in rela.iter_relocations():
            sym = symtab.get_symbol(r["r_info_sym"])
            if sym["st_shndx"] == "SHN_UNDEF":
                name = sym.name
            else:
                check(sym["st_value"] == 0, "section offset")
                name = elf.get_section(sym["st_shndx"]).name
            yield r["r_offset"], r["r_info_type"], r["r_addend"], name

    def function(needle, address):
        sym, = [s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and needle in s.name]
        sec = elf.get_section(sym["st_shndx"])
        check(sec.name == ".text." + sym.name and sym["st_value"] == 0
              and sec.data_size == sym["st_size"], needle)
        check(image.exact_fde(address) == (address, address + sec.data_size), "extent")
        return sec

    def section(name):
        sec = elf.get_section_by_name(name)
        check(sec is not None, name)
        return sec

    def location(name, va, col):
        sec = section(name)
        (off, kind, add, path), = fixups(sec)
        check((off, kind) == (0, 1) and sec.data_size == 24 and sec.data() == data(va, 24), "Location")
        count, line, column = struct.unpack_from("<QII", sec.data(), 8)
        check((line, column) == (219, col) and path.startswith(".rodata"), "once.rs")
        literal = section(path).data()[add:add+count]
        check(literal == data(relative[va], count) and literal.endswith(b"/library/std/src/sync/once.rs"),
              "full compiler path")

    def got(slot, va):
        g = image.named[".got"]
        check(g["address"] <= slot < g["address"] + g["size"] and slot % 8 == 0, "GOT")
        if va is not None:
            check(relative[slot] == va, "GOT target")
            image.exact_fde(va)
        return slot

    def compare(sec, va, expected):
        relas = list(fixups(sec))
        check(len(relas) == len(expected), "RELA count")
        source, capture = sec.data(), data(va, sec.data_size)
        rows = []
        for (off, kind, add, name), (i, k, a, dest, tag) in zip(relas, expected):
            check((off, kind, add) == (i, k, a) and tag in name, (hex(va), off, name))
            check(source[i:i+4] == bytes(4), "placed field")
            actual = va + i + 4 + struct.unpack_from("<i", capture, i)[0]
            check(actual == dest, (hex(va+i), hex(actual), hex(dest)))
            rows.append(dict(offset=i, kind=k, addend=a, symbol=name, destination=hex(dest)))
        stats = byte_progress.compare(source, capture, rows)
        check(stats["relocation_qualified"], stats)
        return rows, stats

    # GLOB_DAT dynamic symbol, separate from the relative GOT slots.
    dyn = ELFFile(io.BytesIO(image.blob)).get_section_by_name(".dynsym")
    symbol, = [s for slot, kind, add, s in image.relocations()
               if slot == 0x64DFB50 and kind == 6 and add == 0]
    check(dyn.get_symbol(symbol).name == "memcmp", "memcmp slot")
    memcmp = got(0x64DFB50, None)
    lookup = function("amount_by_address", START)
    check(lookup.data_size == END-START and relative[0x64E6498] == START, "lookup")
    check(image.exact_fde(0x44A9430)[1] == 0x44A97AF and data(0x44A95DA, 2) == b"\xff\x15"
          and 0x44A95E0 + struct.unpack("<i", data(0x44A95DC, 4))[0] == 0x64E6498, "amount caller")
    ring = function("find_address", 0x4555250)
    compare(ring, 0x4555250, [(i, 9, -4, memcmp, "memcmp")
                              for i in [0x44, 0xE8, 0x11A, 0x198, 0x1CE]])
    names = {i: name for i, _, _, name in fixups(lookup)}
    cell = section(names[0x151])
    check("5EMPTY" in cell.name and cell.data() == data(CELL, 64) and cell.data()[56] == 3,
          "LazyLock initial state")
    (off, kind, addend, ctor), = fixups(cell)
    check((off, kind, addend) == (0, 1, 0) and "amount..ThirdValue" in ctor
          and "Default$GT$7default" in ctor and relative[CELL] == 0x3714110, "constructor")
    check(image.exact_fde(0x3714110)[1] == 0x3714141, "constructor extent")
    default = HERE.parent / "RE-001-i3925-vaults-third-default/body.hex"
    check(data(0x3714110, 49) == bytes.fromhex(default.read_text()), "constructor code")
    location(names[0x19C], TABLE + 40, 20)
    table = section(names[0x195])
    check(table.data() == data(TABLE, 40) and struct.unpack("<5Q", table.data()) == (0, 8, 8, 0, 0),
          "vtable shape")
    methods = []
    for off, marker, va in [(24, "vtable.shim", 0x36CD530), (32, "call_once_force", 0x36CCBC0)]:
        method = function(marker, va)
        methods.append((off, 1, 0, method.name))
        check(relative[TABLE+off] == va, "method slot")
        loc = next(fixups(method))[3]
        location(loc, TABLE + 64, 49)
        compare(method, va, [(0x50, 2, -4, TABLE + 64, loc),
                             (0x56, 9, -4, got(0x64DF830, 0x1680C10), "unwrap_failed"),
                             (0x5C, 9, -4, got(0x64DFFD0, 0x5C9D1A0), "panic_poisoned")])
    check(list(fixups(table)) == methods, "method order")
    expected = [(0x45, 9, -4, memcmp, "memcmp"), (0xF4, 4, -4, 0x4555250, ring.name)]
    for i, delta in [(0x134, 56), (0x143, 56), (0x151, 0), (0x16D, 56), (0x178, 0), (0x18E, 56)]:
        expected.append((i, 2, delta-4, CELL + delta, cell.name))
    expected.extend([(0x195, 2, -4, TABLE, table.name), (0x19C, 2, -4, TABLE + 40, names[0x19C]),
                     (0x1AC, 9, -4, got(0x64DF9F0, 0x5C87D50), "Once4call")])
    rows, stats = compare(lookup, START, expected)
    for j in range(len(expected)):
        wrong = expected.copy()
        i, k, a, dest, tag = wrong[j]
        wrong[j] = i, k, a, dest+8, tag
        try:
            compare(lookup, START, wrong)
        except ValueError as exc:
            check(exc.args[0][0] == hex(START+i), "wrong control")
        else:
            raise ValueError("unbound displacement")
    capture = data(START, END-START)
    for i in range(len(capture)):
        mutant = bytearray(capture)
        mutant[i] ^= 1
        masked = any(r["offset"] <= i < r["offset"] + 4 for r in rows)
        check(byte_progress.compare(lookup.data(), mutant, rows)["relocation_qualified"] == masked,
              "non-RELA control")
    return lookup.data(), {"relocations": rows, "comparison": stats, "target_sha256": SHA,
                           "target_body_sha256": sha(capture), "symbol": lookup.name[6:]}


def portable(record):
    # The absolute path of the Cargo path dependency affects only these
    # compiler identifiers. Keep the original result, including full names.
    def symbol(name):
        name = re.sub(r"17h[0-9a-f]{16}E$", "17h<hash>E", name)
        return re.sub(r"(?<=Lanon\.)[0-9a-f]{32}(?=\.)", "<hash>", name)
    return {**record, "symbol": symbol(record["symbol"]),
            "relocations": [{**r, "symbol": symbol(r["symbol"])} for r in record["relocations"]]}


EXPECTED_CARGO_TOML_EXACT = ['[package]', 'name = "vault-amount-lookup"', 'version = "0.1.0"', 'license = "MIT"', 'edition = "2021"', '[lib]', 'path = "lookup.rs"', '[dependencies]', 'node115-vault-weight-update = { path = "../../../src/node115-vault-weight-update" }', '[workspace]']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'

EXPECTED_CARGO_LOCK_EXACT = ['# This file is automatically @generated by Cargo.', '# It is not intended for manual editing.', 'version = 4', '', '[[package]]', 'name = "node115-vault-weight-update"', 'version = "0.1.0"', '', '[[package]]', 'name = "vault-amount-lookup"', 'version = "0.1.0"', 'dependencies = [', ' "node115-vault-weight-update",', ']']

def cargo_lock_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_LOCK_EXACT else 'Cargo.lock'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    if cargo_lock_exact_mismatch(open(_exact_dir / 'Cargo.lock').read().splitlines()):
        raise AssertionError('Cargo.lock exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print(HERE.name, SHA, subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    image = x.load_image(expected=SHA)
    body, result = inspect(build(), image)
    check(inspect(build(), image) == (body, result), "two clean builds")
    print("0x44a95da via 0x64e6498 -> 0x369a210, 0x369a303 -> 0x4555250")
    print("dependency checks: five ring search GOT fields, two Once vtable methods and six fields")
    print("two builds", result["comparison"])
    for row in result["relocations"]:
        print(hex(START + row["offset"]), row["symbol"], "->", row["destination"])
    print("rejected 11 shifted destinations and 390 unmasked one-bit controls")
    record = str(RECORD.relative_to(ROOT))
    window = {"id": "node115-i3925-vaults-amount-lookup-369a210",
              "component": "vaults", "target": "node115", "start": START, "end": END,
              "label": "Vault amount third address lookup with eager LazyLock fallback (0x369a210)",
              "target_body_sha256": result["target_body_sha256"],
              "source": {"path": str(BODY.relative_to(ROOT)), "encoding": "hex",
                         "offset": 0, "body_sha256": sha(body)},
              "source_kind": "first-party clean-room rebuild",
              "boundary_basis": "Complete #115 .eh_frame FDE and Rust 1.95.0 release STT_FUNC",
              "evidence": record, "relocations": {"path": record, "pointer": ["relocations"]}}
    result["window"] = window
    if args.register:
        check(not registry.overlaps(), "existing overlaps")
        check(not any(w["target"] == "node115" and w["start"] < END and START < w["end"]
                      for w in registry.load()["windows"]), "occupied interval")
        print("pre-registration overlaps 0, interval free")
        BODY.write_text(body.hex() + "\n")
        RECORD.write_text(json.dumps(result, indent=2) + "\n")
        pins = {str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in [BODY, RECORD]}
        check(registry.upsert_windows([window], evidence=pins) == (0, 1), "registration")
    check(portable(json.loads(RECORD.read_text())) == portable(result)
          and bytes.fromhex(BODY.read_text()) == body,
          "committed evidence drift")
    check(not registry.overlaps(), "registry overlap")
    index = registry.load()
    sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
    import moved  # the window moved to its owner after review; compare as registered by this packet
    check(window in moved.restore(index["windows"]), "registration drift")
    for f in [BODY, RECORD]:
        check(index["evidence_sha256"][str(f.relative_to(ROOT))] == sha(f.read_bytes()), f)
    print("post-registration overlaps 0, verified registry and both pins")


if __name__ == "__main__":
    main()
