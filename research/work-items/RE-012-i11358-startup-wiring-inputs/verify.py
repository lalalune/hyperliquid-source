"""#11358. Check node #115 static anchors and the offline Rust startup calls."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import sys
import tomllib

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def target():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(blob).hexdigest() == SHA, "target digest")
    sec = sections(blob)
    _, frames = eh_frame_records(blob, sec)
    bounds = {(f["start"], f["end"]) for f in frames}
    text = next(s for s in sec if s["name"] == ".text")
    print("node115", SHA, "Capstone", capstone.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end in [(0x1778c60, 0x1778cca), (0x564d390, 0x564d6d8), (0x5654bf0, 0x5655d5c)]:
        require((start, end) in bounds, "FDE")
        offset = text["offset"] + start - text["address"]
        body = blob[offset:offset + end - start]
        print("FDE", hex(start), hex(end), sha256(body).hexdigest())
        instructions = list(md.disasm(body, start))
        require(sum(i.size for i in instructions) == len(body), "short decode")
        if start == 0x5654bf0:
            for site in (0x56550de, 0x56551e9):
                ins = next(i for i in instructions if i.address == site)
                require(ins.mnemonic == "call" and ins.bytes[:2] == b"\xff\x15", "call")
                slot = site + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
                require(slot == 0x64ebcb8, "constructor slot")
                print("caller", hex(site), ins.bytes.hex(), hex(slot))
    rela = next(s for s in sec if s["name"] == ".rela.dyn")
    records = struct.iter_unpack("<QQq", blob[rela["offset"]:rela["offset"] + rela["size"]])
    require([(info, addend) for off, info, addend in records if off == 0x64ebcb8]
            == [(8, 0x564d390)], "constructor relocation")
    print("R_X86_64_RELATIVE 0x64ebcb8 -> 0x564d390")


def body(mir, name):
    return mir.split("\nfn " + name + "(", 1)[1].split("\n}", 1)[0]


def wiring(lib, binary):
    command = body(binary, "main")
    parser = body(lib, "cli::parse_args")
    health = body(lib, "workspace_health")
    require(" = hl_node::cli::parse_args::<" in command and " = workspace_health(" in command,
            "main command path")
    packages = tomllib.loads((ROOT / "src/hl-node/Cargo.toml").read_text())["dependencies"]
    # These are calls in the specific functions, not matches across the whole MIR.
    calls = {
        "node115-startup-output": (parser, ["OutputSettings::read::"]),
        "node-runtime": (parser, ["validate_chains(", "AuxStreamConfig::validate("]),
        "global-constants": (health, ["<ChainDisplay as ToString>::to_string("]),
        "node115-base": (health, ["split_unix_day_seconds("]),
        "bincode-fork": (health, ["encode_to_vec::<u64>(", "decode_from_slice::<u64>("]),
        "net-utils": (health, ["compress_prepend_size(", "decompress_size_prepended("]),
    }
    for package, (fn, markers) in calls.items():
        require("path" in packages[package], package)
        for marker in markers:
            row = next((r for r in fn.splitlines() if " = " + marker in r and " -> [" in r), None)
            require(row, "missing call " + marker)
    scope = lib.split("\nfn startup_crates(", 1)[1].split("\nfn ", 1)[0]
    names = re.findall(r'const "([\w-]+)"', scope)
    require(names == list(calls) and " = startup_crates()" in health, "reported crates")
    return calls


if __name__ == "__main__":
    target()
    files = [p.read_text() for p in sorted(Path(sys.argv[1]).glob("hl_node-*.mir"))]
    lib, = (x for x in files if "\nfn workspace_health(" in x)
    binary, = (x for x in files if "\nfn main(" in x)
    for name, (_, markers) in wiring(lib, binary).items():
        print(name, *markers)
    for marker in [" = OutputSettings::read::", " = compress_prepend_size(", 'const "net-utils"']:
        try:
            wiring(lib.replace(marker, "removed"), binary)
        except ValueError:
            print("rejected", marker.strip())
        else:
            raise ValueError("survived control " + marker)
