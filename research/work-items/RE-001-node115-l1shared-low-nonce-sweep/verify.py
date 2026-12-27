"""Static #115 nonce sweep comparison. Only Cargo compiles code, neither ELF runs."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3D97890, 0x3D97A86
SLOT, DEALLOC = 0x64DF4A0, 0x635DE30
SYMBOL = "_rjem_sdallocx"
FIELDS = {0xd1: bytes.fromhex("ff15"), 0xe5: bytes.fromhex("488b1d")}
CARGO = ["cargo", "+1.95.0", "rustc", "--bin", "nonce_sweep", "--offline",
         "--locked", "--release", "--", "-Ccodegen-units=8", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "cargo"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    print(" ".join(CARGO), flush=True)
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, capture_output=True)
    if proc.returncode:
        sys.exit(proc.stderr.decode())
    data = (path / "out/release/nonce_sweep").read_bytes()
    print("linked .text", digest(Elf(data).table(".text")), flush=True)
    return data


class Elf:
    def __init__(self, data):
        self.data = data
        self.secs = sections(data)

    def table(self, name):
        s, = [s for s in self.secs if s["name"] == name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def read(self, va, size):
        s, = [s for s in self.secs if s["address"] and s["type"] != 8 and
              s["address"] <= va and va + size <= s["address"] + s["size"]]
        off = va - s["address"] + s["offset"]
        return self.data[off:off + size]

    def relative(self, slot):
        entries = struct.iter_unpack("<QQq", self.table(".rela.dyn"))
        (info, value), = [(i, v) for a, i, v in entries if a == slot]
        require(info == 8, "expected R_X86_64_RELATIVE")
        return value


def destination(code, start, off):
    return start + off + 4 + struct.unpack_from("<i", code, off)[0]


def check_fields(fields):
    require([f["offset"] for f in fields] == list(FIELDS), "relocation inventory")
    for f in fields:
        require((f["width"], f["type"], f["addend"], f["symbol"]) ==
                (4, 9, -4, SYMBOL), "expected sdallocx GOTPCREL -4")


def check_code(body, start, slot):
    require(len(body) == END - START, "extent")
    for off, opcode in FIELDS.items():
        require(body[off - len(opcode):off] == opcode, "GOT opcode")
        require(destination(body, start, off) == slot, "incorrect GOT destination")
    require(body[0x1c3:0x1c5] == b"\xff\xd3", "second call via rbx")


def compiled(elf):
    names = elf.table(".strtab")
    syms = [(names[n:names.index(0, n)].decode(), va, size, info & 15)
            for n, info, _, _, va, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]
    (name, va, size), = [(n, a, s) for n, a, s, t in syms if t == 2 and "10retain_mut17h" in n]
    (dealloc,) = [a for n, a, s, t in syms if n == SYMBOL and t == 2 and s]
    body = elf.read(va, size)
    fields = []
    for addr, info, addend in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if va <= addr < va + size:
            symbol, value, _, _ = syms[info >> 32]
            require(value == dealloc, "static symbol value")
            fields.append(dict(offset=addr - va, type=info & 0xffffffff, width=4,
                               addend=addend, symbol=symbol))
    check_fields(fields)
    slot = destination(body, va, fields[0]["offset"])
    require(elf.relative(slot) == dealloc, "compiled GOT")
    check_code(body, va, slot)
    return body, fields, dict(name=name, start=va, slot=slot, dealloc=dealloc,
                              text_sha256=digest(elf.table(".text")))


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    elf = Elf(data)
    fde, = [r for r in eh_frame_records(data, elf.secs)[1] if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    calls = {}
    for site, callee in ((0x3be8475, 0x3ed33f0), (0x3ed3405, START)):
        call = elf.read(site, 5)
        require(call[0] == 0xe8 and destination(call, site, 1) == callee, "caller")
        calls[hex(site)] = call.hex()
    body = elf.read(START, END - START)
    check_code(body, START, SLOT)
    require(elf.relative(SLOT) == DEALLOC, "target GOT")
    # Stripped symbol. Confirm the size, flag and page-alignment tests at the pinned entry.
    prefix = elf.read(DEALLOC, 33)
    require(prefix.startswith(bytes.fromhex("f30f1efa4881fe00100000")) and
            prefix[17:19] == b"\x85\xd2" and prefix[25:31] == bytes.fromhex("f7c7ff0f0000"),
            "sdallocx entry")
    return body, dict(fde=fde, calls=calls, slot=SLOT, dealloc=DEALLOC, entry=prefix.hex())


def validate(source, captured, fields, info):
    check_fields(fields)
    check_code(source, info["start"], info["slot"])
    check_code(captured, START, SLOT)
    result = compare(source, captured, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    return result


def controls(source, captured, fields, info):
    count = 0

    def reject(*args):
        nonlocal count
        try:
            validate(*args)
        except ValueError:
            count += 1
        else:
            raise ValueError("accepted mutation")

    for side in range(2):
        for off in range(END - START):
            pair = [source, captured]
            bad = bytearray(pair[side])
            bad[off] ^= 1
            pair[side] = bad
            reject(*pair, fields, info)
    for i in range(len(fields)):
        for change in (dict(type=4), dict(addend=0), dict(symbol="_rjem_free")):
            mutated = fields.copy()
            mutated[i] = dict(fields[i], **change)
            reject(source, captured, mutated, info)
    return count


EXPECTED_OFFLINE_LOG_EXACT = ["rustc 1.95.0 (59807616e 2026-04-14) target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 {'fde': {'fde': 15083972, 'cie': 13266648, 'start': 64583824, 'end': 64584326, 'lsda': None}, 'calls': {'0x3be8475': 'e876af2e00', '0x3ed3405': 'e88644ecff'}, 'slot': 105772192, 'dealloc': 104193584, 'entry': 'f30f1efa4881fe001000000f878f00000085d20f8587000000f7c7ff0f0000747f'}", 'cargo +1.95.0 rustc --bin nonce_sweep --offline --locked --release -- -Ccodegen-units=8 -Clink-arg=-Wl,--emit-relocs', 'linked .text 306926dd34672413ca1edff71da18cb2f1e4334a9c585bdcb884a7df776017df', 'cargo +1.95.0 rustc --bin nonce_sweep --offline --locked --release -- -Ccodegen-units=8 -Clink-arg=-Wl,--emit-relocs', 'linked .text 306926dd34672413ca1edff71da18cb2f1e4334a9c585bdcb884a7df776017df', "{'name': '_ZN5alloc3vec16Vec$LT$T$C$A$GT$10retain_mut17h3539af28ce8f8c09E', 'start': 203824, 'slot': 771048, 'dealloc': 471120, 'text_sha256': '306926dd34672413ca1edff71da18cb2f1e4334a9c585bdcb884a7df776017df'} [{'offset': 209, 'type': 9, 'width': 4, 'addend': -4, 'symbol': '_rjem_sdallocx'}, {'offset': 229, 'type': 9, 'width': 4, 'addend': -4, 'symbol': '_rjem_sdallocx'}] {'bytes': 502, 'raw_equal_bytes': 494, 'relocation_bytes': 8, 'non_relocation_bytes': 494, 'equal_non_relocation_bytes': 494, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [209, 210, 211, 212, 229, 230, 231, 232], 'non_relocation_difference_offsets': []} rejected 1010", '', 'cargo +1.95.0 test --offline --locked (empty CARGO_HOME, probe/Cargo.toml)', 'running 2 tests', 'test tests::stable_across_holes ... ok', 'test tests::wraps_and_exhaustion ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test_complete_retain (test_l1shared_low_nonce_sweep_115.NonceSweepTests.test_complete_retain) ... ok', 'test_every_byte_and_field (test_l1shared_low_nonce_sweep_115.NonceSweepTests.test_every_byte_and_field) ... ok', 'test_missing_and_duplicate (test_l1shared_low_nonce_sweep_115.NonceSweepTests.test_missing_and_duplicate) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.243s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    captured, observation = target()
    print(version, "target", SHA, observation, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = compiled(Elf(build(Path(tmp) / "first")))
        second = compiled(Elf(build(Path(tmp) / "second")))
    require(first == second, "two-build drift")
    body, fields, info = first
    result = validate(body, captured, fields, info)
    rejected = controls(body, captured, fields, info)
    sources = {f: digest((HERE / "probe" / f).read_bytes())
               for f in ("Cargo.toml", "Cargo.lock", "src/main.rs")}
    report = dict(target_sha256=SHA, target=observation, compiler=version, cargo=CARGO,
                  sources=sources, builds=2, compiled=info, relocations=fields,
                  raw_target_hex=captured.hex(), comparison=result, rejected=rejected)
    print(info, fields, result, "rejected", rejected)
    for name, content in (("body.bin", body), ("records.json", (json.dumps(report, indent=2) + "\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        else:
            require(path.read_bytes() == content, name + " drift")


if __name__ == "__main__":
    main()
