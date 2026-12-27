"""Static #115 ExtraAgent struct-map comparison. No captured executable runs."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-node115-l1shared-low-nonce-sweep/verify.py"
spec = importlib.util.spec_from_file_location("nonce_sweep", BASE)
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
Elf, digest, require, dest = sweep.Elf, sweep.digest, sweep.require, sweep.destination
START, END = 0x3be94c0, 0x3be97c3
CALLERS = [0x415c73e, 0x415c8fe, 0x415c998, 0x415c9cd, 0x415cbcd]
EXPECTED = [
    (73, 4, "e8", 0x3d4f9a0, "13write_map_len"),
    (118, 4, "e8", 0x3d50540, "15write_array_len"),
    (207, 4, "e8", 0x41c6610, "9write_str"),
    (290, 2, "488d15", 0x459f78, "anon."),
    (308, 4, "e8", 0x419a5c0, "24serialize_newtype_struct"),
    (430, 9, "ff15", 0x64e4d08, "10to_hex_raw"),
    (441, 4, "e8", 0x41c6610, "9write_str"),
    *((off, 4, "e8", 0x43bd910, "21do_reserve_and_handle")
      for off in (536, 585, 627, 666, 706, 751)),
]
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
         "-p", "hl_l1s_maser_l1", "--", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "home"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    proc = subprocess.run(CARGO, cwd=HERE / "harness", env=env, capture_output=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode())
    data = (path / "out/release/hl_l1s_maser_l1").read_bytes()
    print("linked .text", digest(Elf(data).table(".text")), flush=True)
    return data


def assess(source, captured, va, fields):
    require(len(source) == len(captured) == END - START, "extent")
    require(len(fields) == len(EXPECTED), "relocation inventory")
    for f, (o, kind, op, td, name) in zip(fields, EXPECTED):
        opcode = bytes.fromhex(op)
        require((f["offset"], f["type"], f["addend"]) == (o, kind, -4), "field kind")
        for code, base, expected in ((source, va, f["compiled_va"]), (captured, START, td)):
            require(code[o-len(opcode):o] == opcode and dest(code, base, o) == expected,
                    "operand destination")
        require(name in f["symbol"] and f["target_va"] == td, "symbol or target")
    raw = sweep.compare(source, captured, fields)
    require(raw["equal_non_relocation_bytes"] == 719, "unmasked bytes")
    return raw


def check_helpers(elf, addresses, target):
    # Check the three MessagePack marker families, plus the shared capacity growth policy.
    for td, marker, long_marker in ((0x3d4f9a0, 0x80, 0xdf), (0x3d50540, 0x90, 0xdd)):
        code = elf.read(addresses[td], 88)
        require(code[33:38] == bytes([0xbd, marker, 0, 0, 0]) and
                code[73:77] == bytes([0x40, 0x80, 0xfd, long_marker]), "container header")
    string = elf.read(addresses[0x41c6610], 88)
    require(string[28:31] == bytes.fromhex("40b5a0") and
            bytes.fromhex("4080fddb") in string, "string markers")
    reserve = elf.read(addresses[0x43bd910], 96)
    require(bytes.fromhex("4981f901040000") in reserve and
            bytes.fromhex("bb08000000") in reserve, "capacity thresholds")
    require(elf.read(addresses[0x459f78], 4) == b"Time", "Time name")

    # RMP's extension-name discriminator is immediate on #115 and loaded in the probe.
    va = addresses[0x419a5c0]
    code = elf.read(va, 172)
    if target:
        require(code[18:26] + code[36:38] == b"_ExtStruct", "target extension name")
        error_off = 0x87
    else:
        require(elf.read(dest(code, va, 19), 8) + elf.read(dest(code, va, 30), 2)
                == b"_ExtStruct", "probe extension name")
        error_off = 0x8c
    require(elf.read(dest(code, va, error_off), 14) == b"expected tuple", "extension error")

    writer = elf.relative(addresses[0x64e4d08])
    code = elf.read(writer, 96)
    require((bytes.fromhex("66c7073078") if target else bytes.fromhex("66c7063078"))
            in code, "hex prefix")
    digits = dest(code, writer, 0x3c if target else 0x45)
    require(elf.read(digits, 16) == b"0123456789abcdef", "hex alphabet")
    return dict(hex_writer=writer, digits=digits)


def analyse(data, target, captured):
    elf = Elf(data)
    names = elf.table(".strtab")
    syms = [(names[n:names.index(0, n)].decode(), a, size)
            for n, _, _, _, a, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]
    (va,) = [a for n, a, size in syms if "ExtraAgent$GT$9serialize" in n and size == END - START]
    source = elf.read(va, END - START)
    fields, addresses = [], {}
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va + len(source):
            continue
        off, kind = a - va, info & 0xffffffff
        name, sym, length = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, START, off)
        require((elf.relative(pd) if kind == 9 else pd) == sym, "symbol resolution")
        require(addresses.setdefault(td, pd) == pd, "inconsistent repeated destination")
        fields.append(dict(offset=off, type=kind, addend=add, symbol=name.split(".llvm.")[0],
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields)
    require(len(addresses) == len(set(addresses.values())) == 7, "aliased helpers")
    helpers = check_helpers(elf, addresses, False)
    return dict(compiled_start=va, compiled_hex=source.hex(), fields=fields,
                helpers=helpers, byte_comparison=raw)


def mutations(record):
    a, b = bytes.fromhex(record["compiled_hex"]), bytes.fromhex(record["target_hex"])
    count = 0

    def reject(left, right, fields):
        nonlocal count
        try:
            assess(left, right, record["compiled_start"], fields)
        except ValueError:
            count += 1
        else:
            raise ValueError("missed corruption")

    for i in range(len(a)):
        for side in range(2):
            pair = [bytearray(a), bytearray(b)]
            pair[side][i] ^= 1
            reject(*pair, record["fields"])
    for i, f in enumerate(record["fields"]):
        fields = record["fields"].copy()
        fields[i] = dict(f, type=0)
        reject(a, b, fields)
    return count


EXPECTED_OFFLINE_LOG_EXACT = ["rustc 1.95.0 (59807616e 2026-04-14) a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '-p', 'hl_l1s_maser_l1', '--', '-Clink-arg=-Wl,--emit-relocs']", 'linked .text a50a06591d517014b28e6cb30569ecf4e4bf4fce7e0f9ab16b3fc4c564e49636', 'linked .text a50a06591d517014b28e6cb30569ecf4e4bf4fce7e0f9ab16b3fc4c564e49636', "{'bytes': 771, 'raw_equal_bytes': 731, 'relocation_bytes': 52, 'non_relocation_bytes': 719, 'equal_non_relocation_bytes': 719, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [73, 74, 75, 76, 118, 119, 120, 121, 208, 209, 290, 291, 292, 293, 308, 310, 430, 431, 432, 433, 442, 443, 536, 537, 538, 585, 586, 587, 627, 628, 629, 666, 667, 668, 706, 707, 708, 751, 752, 753], 'non_relocation_difference_offsets': []} rejected 1555", 'cargo +1.95.0 test --offline --locked (empty CARGO_HOME, harness/Cargo.toml)', 'test map_keys_and_omissions ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '[1/3] test_l1shared_low_extra_agent_map_115.py', 'test_complete_comparison (test_l1shared_low_extra_agent_map_115.ExtraAgentTests.test_complete_comparison) ... ok', 'test_wrong_helper_or_literal (test_l1shared_low_extra_agent_map_115.ExtraAgentTests.test_wrong_helper_or_literal) ... ok', '', '----------------------------------------------------------------------', 'Ran 2 tests in 0.179s', '', 'OK']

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
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "version")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == sweep.SHA, "target digest")
    target = Elf(data)
    fde, = [r for r in sweep.eh_frame_records(data, target.secs)[1] if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    for caller in CALLERS:
        call = target.read(caller, 5)
        require(call[0] == 0xe8 and dest(call, caller, 1) == START, "caller")
    helpers = check_helpers(target, {x[3]: x[3] for x in EXPECTED}, True)
    require(helpers["hex_writer"] == 0x2eabb50, "target GOT")
    captured = target.read(START, END - START)
    print(version, sweep.SHA, CARGO, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        second = build(Path(tmp) / "two")
    require(Elf(first).table(".text") == Elf(second).table(".text"), "text drift")
    result = analyse(first, target, captured)
    require(result == analyse(second, target, captured), "record drift")
    result.update(target_hex=captured.hex(), target_sha256=sweep.SHA, fde=fde,
                  compiler=version, cargo=CARGO, builds=2, callers=CALLERS, target_helpers=helpers,
                  source_hashes={p: digest((HERE / "harness" / p).read_bytes())
                                 for p in ("Cargo.lock", "Cargo.toml", "l1/Cargo.toml",
                                           "l1/src/main.rs", "util/Cargo.toml", "util/src/lib.rs")})
    result["mutations_rejected"] = mutations(result)
    print(result["byte_comparison"], "rejected", result["mutations_rejected"])
    body = bytes.fromhex(result["compiled_hex"])
    result["text_sha256"] = digest(Elf(first).table(".text"))
    binary = HERE / "body.bin"
    path = HERE / "records.json"
    if args.write:
        binary.write_bytes(body)
        path.write_text(json.dumps(result, indent=2) + "\n")
    else:
        require(binary.read_bytes() == body, "compiled body drift")
        require(json.loads(path.read_bytes()) == result, "record drift")


if __name__ == "__main__":
    main()
