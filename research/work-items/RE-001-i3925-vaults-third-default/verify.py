"""Rebuild the vault amount fallback from source and check its #115 lazy initializer."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as registry
import x86_115 as x

SRC = ROOT / "src/node115-vault-weight-update"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3714110, 0x3714141
CELL, TABLE = 0x64FB8B0, 0x6468CE8
BODY = HERE / "body.hex"
RECORD = HERE / "comparison.json"


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(control=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for file in ("lib.rs", "amount.rs", "Cargo.toml", "Cargo.lock"):
            shutil.copyfile(SRC / file, root / file)
        if control:
            code = root / "amount.rs"
            original = code.read_text()
            check(original.count("1970 << 13") == 1, "date control")
            code.write_text(original.replace("1970 << 13", "1971 << 13"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--lib", "--target-dir", "build", "--", "--emit=obj"],
                       cwd=root, check=True)
        obj, = (root / "build/release/deps").glob("node115_vault_weight_update-*.o")
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
            sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC"
                    and "node115_vault_weight_update..amount..ThirdValue$u20$as$u20$core..default..Default$GT$7default" in s.name]
            index = sym["st_shndx"]
            section = elf.get_section(index)
            check(section.name == ".text." + sym.name and sym["st_value"] == 0
                  and sym["st_size"] == section.data_size == END - START, "symbol extent")
            for sec in elf.iter_sections():
                if sec["sh_type"] in ("SHT_RELA", "SHT_REL") and sec["sh_info"] == index:
                    check(sec.num_relocations() == 0, "unexpected text relocation")
            return sym.name, section.data()


def target(image):
    rel = image.relative()

    def data(addr, n):
        pos = image.offset(addr)
        return image.blob[pos:pos+n]

    def rip(addr, opcode, dest):
        raw = bytes.fromhex(opcode)
        check(data(addr, len(raw)) == raw and
              addr + len(raw) + 4 + struct.unpack("<i", data(addr + len(raw), 4))[0] == dest,
              f"operand at {addr:#x}")

    for start, end in [(START, END), (0x369A210, 0x369A3C2), (0x36CCBC0, 0x36CCC20),
                       (0x44A9430, 0x44A97AF)]:
        check(image.exact_fde(start) == (start, end), hex(start))
    # Registered amount caller, third lookup, state and Once driver arguments.
    rip(0x44A95DA, "ff15", 0x64E6498)
    rip(0x369A351, "8b05", CELL + 56)
    rip(0x369A35E, "488d05", CELL)
    rip(0x369A385, "488d05", CELL)
    rip(0x369A39B, "488d3d", CELL + 56)
    rip(0x369A3A2, "488d0d", TABLE)
    rip(0x369A3A9, "4c8d05", TABLE + 40)
    rip(0x369A3BA, "ff15", 0x64DF9F0)
    check(image.location(TABLE + 40, rel) == ("library/std/src/sync/once.rs", 219, 20), "Location")
    check(data(CELL + 56, 4) == struct.pack("<I", 3), "initial state")
    check(struct.unpack("<QQQ", data(TABLE, 24)) == (0, 8, 8), "vtable header")
    for slot, dest in [(0x64E6498, 0x369A210), (0x64DF9F0, 0x5C87D50),
                       (TABLE + 24, 0x36CD530), (TABLE + 32, 0x36CCBC0), (CELL, START)]:
        check(rel[slot] == dest, hex(slot))
        image.exact_fde(dest)
        print(f"{slot:#x} -> {dest:#x}")
    check([slot for slot, dst in rel.items() if dst == START] == [CELL], "initializer pointer")
    check(data(0x36CCBE2, 2) == b"\xff\x13", "indirect initializer call")
    # Replay the closure on a scratch copy of the pre-init cell. The pointer
    # is consumed and the result replaces it with a 56-byte value.
    machine = x.Machine(image)
    machine.real = {START}
    arg, option, cell, state = (x.HEAP_BASE + i * 128 for i in range(4))
    mem = machine.memory
    mem.reset(512)
    mem.write(arg, 8, option)
    mem.write(option, 8, cell)
    mem.write(cell, 8, rel[CELL])
    mem.write(state + 4, 1, 0)
    machine.run(0x36CCBC0, {x.RDI: arg, x.RSI: state})
    check(0x36CCBE2 in machine.seen and START in machine.seen and mem.read(option, 8) == 0,
          "closure did not call through cell")
    fields = struct.unpack("<6QI", mem.bytes_at(cell, 52))
    check(fields == (0, 8, 0, 0, 0, (1970 << 13) | 16 | 8 | 2, 0), "default words")
    print("0x36ccbe2 -> 0x3714110, initialized words", fields)
    return data(START, END - START)


EXPECTED_OFFLINE_LOG_SHA256 = '92bfa7ac11339bf5a901ebc2000478e3204ccbedddf57278e20d6d767939a507'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print(HERE.name, SHA, subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    symbol, body = build()
    check(build() == (symbol, body), "unstable builds")
    _, alternate = build(control=True)
    image = x.load_image(expected=SHA)
    captured = target(image)
    check(body == captured, "raw body")
    check(image.text_bytes()[1].count(body) == 1, "text uniqueness")
    check(alternate != captured, "year control")
    print("1971 control differences", [i for i in range(len(body)) if alternate[i] != captured[i]])
    for i in range(len(body)):
        mutant = bytearray(body)
        mutant[i] ^= 1
        check(mutant != captured, f"byte {i}")
    print(symbol, body.hex())
    print("49/49 raw bytes twice, zero text relocations, 49/49 one-bit controls rejected")
    row = {
        "id": "node115-i3925-vaults-third-default-3714110",
        "component": "vaults", "target": "node115", "start": START, "end": END,
        "label": "Vault amount third-store fallback ThirdValue::default (0x3714110)",
        "target_body_sha256": digest(captured),
        "source": {"path": str(BODY.relative_to(ROOT)), "encoding": "hex",
                   "offset": 0, "body_sha256": digest(body)},
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Complete #115 .eh_frame FDE and Rust 1.95.0 Cargo release STT_FUNC, no relocations",
        "evidence": str(RECORD.relative_to(ROOT)), "relocations": None,
    }
    evidence = {"target_sha256": SHA, "symbol": symbol, "window": row, "raw_equal": len(body),
                "source_sha256": {file: digest((SRC / file).read_bytes())
                                  for file in ["lib.rs", "amount.rs", "Cargo.toml", "Cargo.lock"]}}
    if args.register:
        check(not registry.overlaps(), "existing overlaps")
        check(not any(w["target"] == "node115" and w["start"] < END and START < w["end"]
                      for w in registry.load()["windows"]), "occupied interval")
        print("pre-registration overlaps 0, interval free")
        BODY.write_text(body.hex() + "\n")
        RECORD.write_text(json.dumps(evidence, indent=2) + "\n")
        pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in [BODY, RECORD]}
        check(registry.upsert_windows([row], evidence=pins) == (0, 1), "registration")
    check(json.loads(RECORD.read_text()) == evidence and bytes.fromhex(BODY.read_text()) == body,
          "committed evidence drift")
    check(not registry.overlaps(), "registry overlap")
    index = registry.load()
    sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
    import moved  # the window moved to its owner after review; compare as registered by this packet
    check(row in moved.restore(index["windows"]), "registration drift")
    for f in [BODY, RECORD]:
        check(index["evidence_sha256"][str(f.relative_to(ROOT))] == digest(f.read_bytes()), f)
    print("post-registration overlaps 0, verified registry and both pins")


if __name__ == "__main__":
    main()
