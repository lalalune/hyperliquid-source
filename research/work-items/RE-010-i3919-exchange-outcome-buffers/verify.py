"""RE-010 #3919. Unplaced allocation and cleanup sections in two outcome handlers."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOC, DROP = 0x5ab74d0, 0x5b259d0
PARENTS = (0x5af2180, 0x5af3990)
DEST = {
    "_rjem_malloc": (0x64df480, 0x6355830, 194),
    "handle_alloc_error": (0x64df490, 0x141e251, 19),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30, 165),
}
PLAN = {
    ALLOC: [(6, "_rjem_malloc"), (27, "handle_alloc_error")],
    DROP: [(33, "_rjem_sdallocx"), (65, "_rjem_sdallocx")],
}
# Offsets in each caller and the argument immediately preceding the call.
SITES = [(0x1202, "bf10000000", ALLOC), (0x1569, "bf20000000", ALLOC),
         (0x17cf, "488dbc2400010000", DROP)]


def build():
    result = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, RUSTFLAGS="-Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                        "--target-dir", tmp, "--", "--emit=obj", "-Csave-temps"], cwd=HERE, env=env, check=True)
        for obj in (Path(tmp) / "release/deps").glob("outcome.outcome.*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for section in elf.iter_sections():
                if section.name == ".text.allocate":
                    va = ALLOC
                elif section.name.startswith(".text._ZN4core3ptr37drop_in_place$LT$outcome..Outcome$GT$17h"):
                    va = DROP
                else:
                    continue
                rela = elf.get_section_by_name(".rela" + section.name)
                require(elf.get_section(rela["sh_info"]).name == section.name and va not in result, "section")
                symbols = elf.get_section(rela["sh_link"])
                fields = []
                for r in rela.iter_relocations():
                    symbol = symbols.get_symbol(r["r_info_sym"])
                    require(symbol["st_shndx"] == "SHN_UNDEF" and symbol["st_value"] == 0, "external")
                    fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                                       width=4, symbol=symbol.name))
                result[va] = section.data(), fields
    require(result.keys() == PLAN.keys(), "missing section")
    return result


def fde(image, start, n):
    require(image.exact_fde(start) == (start, start+n), "extent")
    pos = image.offset(start)
    data = image.blob[pos:pos+n]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm_lite(data, start))
    require(sum(s for _, s, _, _ in ins) == n, "decode")
    return data, {a-start for a, *_ in ins}


def address(data, va, pos):
    return va + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def check(va, body, fields, target, rel):
    for (pos, name), field in zip(PLAN[va], fields, strict=True):
        symbol = field["symbol"]
        require(symbol == name if name.startswith("_rjem") else symbol.endswith("5alloc5alloc18handle_alloc_error"),
                "allocator symbol")
        require(field == dict(offset=pos, kind=9, addend=-4, width=4, symbol=symbol)
                and body[pos:pos+4] == bytes(4), "RELA")
        slot, entry, _ = DEST[name]
        require(address(target, va, pos) == slot and rel[slot] == entry, "GOT destination")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"], "fixed byte")
    return metrics


def context(parent, data):
    for off in (0x72d, 0x137f):
        require(data[off:off+3].hex() == "488d35" and address(data, parent, off+3) == 0x64aa4e8, "Location")
    for pos, prefix, va in SITES:
        require(data[pos-len(prefix)//2:pos].hex() == prefix and data[pos] == 0xe8
                and address(data, parent, pos+1) == va, "argument or callee")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("missed mutation")


def main(save):
    image = load_image(expected=SHA)
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    rel = image.relative()
    require(image.location(0x64aa4e8, rel) == ("l1/src/exchange/impl_outcome.rs", 355, 50), "outcome")
    got = image.named[".got"]
    for name, (slot, entry, n) in DEST.items():
        require(got["address"] <= slot <= got["address"]+got["size"]-8 and rel[slot] == entry, "GOT")
        fde(image, entry, n)
        print(name, hex(slot), "->", hex(entry))
    for parent in PARENTS:
        data, offsets = fde(image, parent, 6145)
        context(parent, data)
        for pos, prefix, va in SITES:
            start = pos-len(prefix)//2
            require({start, pos, 0x72d, 0x137f} <= offsets, "caller instruction boundary")
            print(hex(parent+pos), data[start:pos+5].hex(), "->", hex(va))
            for change in (pos-1, pos+1):
                bad = bytearray(data)
                bad[change] ^= 1
                reject(context, parent, bad)
    (ROOT / "work").mkdir(exist_ok=True)
    obj = build()
    require(obj == build(), "two clean builds")
    print("Two clean ThinLTO builds agree. Rejected 12 argument and call changes")
    records, raw = [], b""
    for va, n, dep, role in [(ALLOC, 31, "rust-alloc", "allocate"), (DROP, 71, "rust-core", "drop_in_place")]:
        body, fields = obj[va]
        target, _ = fde(image, va, n)
        metrics = check(va, body, fields, target, rel)
        print(hex(va), dep, metrics)
        for i in range(n):
            bad = bytearray(target)
            bad[i] ^= 1
            reject(check, va, body, fields, bad, rel)
        for i, (_, name) in enumerate(PLAN[va]):
            bad = fields.copy()
            bad[i] = dict(fields[i], symbol="different")
            reject(check, va, body, bad, target, rel)
            slot = DEST[name][0]
            reject(check, va, body, fields, target, {**rel, slot:0x47171f0})
        records.append(dict(start=va, end=va+n, dependency=dep, role=role, source_offset=len(raw),
                            source_body_sha256=digest(body), target_body_sha256=digest(target), target_hex=target.hex(),
                            sites=[hex(a+pos) for a in PARENTS for pos, _, callee in SITES if callee == va],
                            relocations=fields, comparison=metrics))
        raw += body
    print("Rejected 102 target byte flips, four symbol substitutions and four GOT redirects")
    proof = json.dumps(dict(target_sha256=SHA, bindings=DEST, records=records), indent=2, sort_keys=True)+"\n"
    for path, content in [(HERE/"rebuilt.hex", raw.hex()+"\n"), (HERE/"bindings.json", proof)]:
        if save:
            path.write_text(content)
        require(content == path.read_text(), "replay " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
