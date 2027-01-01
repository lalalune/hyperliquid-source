"""RE-001 #3906. Compile only daily.rs and compare the full node #115 FDE."""
from pathlib import Path
import json
import struct
import subprocess
import sys
from hashlib import sha256

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

START = 0x3b82e70
SLOT = 0x64e27c0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-fp-daily-window-"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    base = "research/work-items/" + HERE.name + "/"
    src, doc = base + "bodies.bin", base + "census.json"
    window = dict(id=WINDOW_PREFIX + "3b82e70", component="foundation", target="node115",
                  start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                  label="Daily window fallback constructor (0x3b82e70)",
                  source_kind="Independent Rust layout model",
                  source=dict(path=src, offset=0, encoding="binary", body_sha256=bodies_sha),
                  boundary_basis="Whole #115 .text FDE equals rustc 1.95.0 STT_FUNC with no relocations",
                  evidence=doc)
    return dict(windows=[window], evidence_sha256={src: bodies_sha, doc: census_sha})


def compile_model(path, level):
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
                    "--crate-type=lib", "-Coverflow-checks=yes", f"-Copt-level={level}",
                    "--emit=obj", "daily.rs", "-o", path], cwd=HERE, check=True)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        require(symtab is not None, "missing .symtab")
        found = symtab.get_symbol_by_name("daily")
        require(found, "missing daily symbol")
        sym, = found
        n = sym["st_shndx"]
        code = elf.get_section(n).data()
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                sym["st_size"] == len(code), "symbol extent")
        require(not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == n
                        for s in elf.iter_sections()), "text relocation")
        return code, elf.get_section_by_name(".eh_frame").data()


def main():
    output = ROOT / "work/f5daily"
    output.mkdir(parents=True, exist_ok=True)
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == SHA, "node #115")
    secs = {s["name"]: s for s in sections(data)}

    def read(section, va, length):
        s = secs[section]
        index = va - s["address"]
        require(0 <= index <= s["size"] - length, section)
        lo = s["offset"] + index
        return data[lo:lo+length]

    _, fdes = eh_frame_records(data)
    fde, = [r for r in fdes if r["start"] == START]
    target = read(".text", START, fde["end"]-START)
    body, eh = compile_model(output/"first.o", 1)
    require(compile_model(output/"second.o", 1) == (body, eh), "second build")
    require(body == target and len(body) == 50, "raw comparison")
    require(fde["lsda"] is None and read(".eh_frame", fde["cie"], 24) == eh[:24], "CIE")
    frame = read(".eh_frame", fde["fde"], 20)
    require(len(eh) == 48 and frame[:4] == struct.pack("<I", 16) and frame[12:] == eh[36:44]
            and eh[36:40] == struct.pack("<I", len(body)) and not any(eh[40:]), "leaf CFI")
    rela = secs[".rela.dyn"]
    bindings = [(info, dest) for slot, info, dest in struct.iter_unpack(
        "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if slot == SLOT]
    require(bindings == [(8, START)], "GOT binding")
    calls = []
    for pc in (0x185cef6, 0x1861c72, 0x19a1321, 0x1d8fda1, 0x1f2df37, 0x2fe3f95,
               0x2fe8ff2, 0x32cf431, 0x3f0b8c2, 0x4092b03, 0x4834766, 0x49de8e1):
        caller, = [r for r in fdes if r["start"] <= pc-13 and pc+6 <= r["end"]]
        context = read(".text", pc-13, 19)
        require(context[13:] == b"\xff\x15"+struct.pack("<i", SLOT-pc-6), "GOT call")
        calls.append(dict(site=hex(pc), owner=hex(caller["start"]), context=context.hex()))
    negative, _ = compile_model(output/"o3.o", 3)
    require(len(negative) == len(body) and negative != target, "alternative optimization")
    for offset in range(len(body)):
        corrupt = bytearray(body)
        corrupt[offset] ^= 1
        require(corrupt != target, "mutated byte")
    require(body[:-1] != target and body+b"\xcc" != target, "extent")
    row = dict(fde, target_body_sha256=sha256(target).hexdigest(), got=hex(SLOT), calls=calls,
               opt3=negative.hex(), opt3_equal=sum(a == b for a, b in zip(negative, target)))
    doc = dict(target_sha256=SHA, records=[row])
    for name, result in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(result)
        require((HERE/name).read_bytes() == result, name)
    print(SHA, hex(START), hex(fde["end"]), row["target_body_sha256"])
    print("opt-level=1 twice: raw 50/50, zero relocations. opt-level=3:", row["opt3_equal"], "/ 50")
    print("PASS CIE, leaf CFI, 12 GOT calls, all 50 flips, short and long controls")


if __name__ == "__main__":
    main()
