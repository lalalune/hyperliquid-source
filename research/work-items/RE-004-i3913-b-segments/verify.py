"""Replay the compact segmented fold. No target execution or operand placement."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-fees/segments"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, EXTENDED = 0x5AB7F60, 0x5AB80CB, 0x5AB80D0
SINGLE, BATCH = "accumulate_compact", "batch"
HELPERS = {
    SINGLE: (0x561DBA0, 663, "d3c5e457442c13f8e393f0e4b7923d02a88f3b497aa95f4aad11da294f1602d7"),
    BATCH: (0x543E100, 1188, "c907c5004120b6e45dcdc6654d32fd001c1326b4dc4cf495786e48d7fb1cc05c"),
}
CALLS = [(84, SINGLE), (221, SINGLE), (261, BATCH), (335, SINGLE)]
FLAGS = "-C save-temps -Crelocation-model=static"


def sha(data):
    return sha256(data).hexdigest()


def extract(out):
    from elftools.elf.elffile import ELFFile

    hit = []
    for path in sorted((out / "release/deps").glob("node115_fee_segments-*.node115_fee_segments-*.rcgu.o.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or "node115_fee_segments3sum17h" not in sym.name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "not a full section")
                rela, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"
                         and s["sh_info"] == sym["st_shndx"]]
                table = elf.get_section(rela["sh_link"])
                rows = []
                for r in rela.iter_relocations():
                    name = table.get_symbol(r["r_info_sym"]).name
                    label, = [k for k in HELPERS if k in name]
                    rows.append(dict(label=label, symbol=name, offset=r["r_offset"],
                                     kind=r["r_info_type"], width=4, addend=r["r_addend"]))
                hit.append((sec.data(), rows))
    result, = hit
    return result


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=str(Path(tmp) / "empty"), CARGO_TARGET_DIR=tmp, RUSTFLAGS=FLAGS)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j6"],
                       cwd=CRATE, env=env, check=True)
        return extract(Path(tmp))


def validate(body, target, rows, start=START):
    require(len(body) == END - START, "extent")
    require([(r["offset"], r["label"]) for r in rows] == CALLS, "callee order")
    result = compare(body, target, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    for r in rows:
        off = r["offset"]
        require((r["kind"], r["addend"], r["width"]) == (4, -4, 4)
                and body[off-1:off+4] == b"\xe8\0\0\0\0", "not original PLT32")
        prefix = "_ZN12node115_fees11volume_fold18accumulate_compact" if r["label"] == SINGLE else "_ZN20node115_fee_segments5batch"
        require(r["symbol"].startswith(prefix + "17h"), "wrong compiled helper")
        addr = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(addr == HELPERS[r["label"]][0], "wrong helper copy")
    return result


def report(image, body, rows):
    require(sha(image) == SHA, "wrong node")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    _, frames, _ = fde_extents(image)
    ends = {r["start"]: r["end"] for r in frames if r["section"] == ".text"}

    def read(addr, size):
        offset = text["offset"] + addr - text["address"]
        return image[offset:offset+size]

    for va, length, digest in HELPERS.values():
        require(ends[va] == va + length and sha(read(va, length)) == digest, "helper FDE")
    require(ends[START] == END and ends[EXTENDED] == EXTENDED + len(body), "fold FDE")
    target = read(START, END - START)
    result = validate(body, target, rows)
    callers = [0x55CF73D, 0x560D0BB, 0x560F1F8]
    for pc in callers:
        op, disp = struct.unpack("<Bi", read(pc, 5))
        require(op == 0xe8 and pc + 5 + disp == START, "compact caller")
    twin = read(EXTENDED, len(body))
    require(compare(body, twin, rows)["relocation_qualified"], "expected masked twin")
    redirections = [EXTENDED + off + 4 + struct.unpack_from("<i", twin, off)[0] for off, _ in CALLS]
    require(redirections == [0x56195A0, 0x56195A0, 0x543DC50, 0x56195A0], "extended destinations")
    for i in range(len(body)):
        corrupt = bytearray(target)
        corrupt[i] ^= 1
        try:
            validate(body, corrupt, rows)
        except ValueError:
            continue
        raise ValueError(f"accepted corruption at {i}")
    print(HERE.name, "#115", SHA)
    print(hex(START), "raw", result["raw_equal_bytes"], "of", len(body),
          "non-relocation differences", len(result["non_relocation_difference_offsets"]))
    print("363 one-bit corruptions rejected, uncredited twin", hex(EXTENDED), list(map(hex, redirections)))
    return dict(target_sha256=SHA, records=[dict(start=START, end=END, source_offset=0,
                source_body_sha256=sha(body), target_body_sha256=sha(target), comparison=result,
                relocations=rows, callers=callers, helpers={k: list(v) for k,v in HELPERS.items()},
                uncredited_twin=dict(start=EXTENDED, destinations=redirections))])


def main():
    data = json.loads((HERE / "records.json").read_text())
    body = bytes.fromhex((HERE / "source.hex").read_text())
    rows = data["records"][0]["relocations"]
    if sys.argv[1:] == ["--build"]:
        for _ in range(2):
            require(build() == (body, rows), "live object drift")
        print("two empty-cache ThinLTO builds reproduced the caller and all four relocations")
    else:
        require(not sys.argv[1:], "use --build or no arguments")
    require(report((ROOT / "artifacts/node/115/hl-node").read_bytes(), body, rows) == data, "record drift")


if __name__ == "__main__":
    main()
