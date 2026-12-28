"""RE-010 #3919. Unplaced reset-index objects and their two upper vote consumers."""
import argparse
import io
import json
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
SOURCE = HERE.parent / "RE-010-node115-whole-exchange-proof/reset.rs"
# Wrapper -> vote FDE, two calls, success continuation, error continuation, fourth-argument offset.
VOTES = {
    0x5490540: (0x538CD30, 0x5395F97, 0x5396836, 0x5394E95, 0x5395FA4, 0xB9B),
    0x54905D0: (0x5397B50, 0x53A0DB7, 0x53A1656, 0x539FCB5, 0x53A0DC4, 0x7C0),
}
FIELDS = [(0x24, 9, -4, "prepare"), (0x4C, 9, -4, "memcpy"), (0x74, 9, -4, "commit")]
SLOTS = {"prepare": 0x64E6480, "memcpy": 0x64DF508, "commit": 0x64E6488}
HELPERS = {"prepare": (0x369B770, 1785), "commit": (0x369B650, 284)}


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--quiet", "--target-dir", tmp, "--", "--emit=obj"], cwd=HERE, check=True)
        obj, = (Path(tmp) / "release/deps").glob("*.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        rela = elf.get_section_by_name(".rela.text.reset")
        sym = elf.get_section(rela["sh_link"])
        text = elf.get_section(rela["sh_info"])
        require(text.name == ".text.reset", "RELA owner")
        fields = [(r["r_offset"], r["r_info_type"], r["r_addend"], sym.get_symbol(r["r_info_sym"]).name)
                  for r in rela.iter_relocations()]
        return text.data(), fields


def slots(image):
    got = image.named[".got"]
    bindings = {}
    for name, va in SLOTS.items():
        require(va % 8 == 0 and got["address"] <= va <= got["address"] + got["size"] - 8, "GOT")
        (kind, addend, index), = [(k, a, i) for s, k, a, i in image.relocations() if s == va]
        if name in HELPERS:
            start, size = HELPERS[name]
            require((kind, addend, index) == (8, start, 0), "relative destination")
            require(image.exact_fde(start) == (start, start + size), "helper FDE")
            dest = hex(start)
        else:
            require((kind, addend) == (6, 0) and index > 0, "GLOB_DAT")
            pos = image.named[".dynsym"]["offset"] + 24 * index
            off, _, _, section = struct.unpack_from("<IBBH", image.blob, pos)
            at = image.named[".dynstr"]["offset"] + off
            require(section == 0 and image.blob[at:at+7] == b"memcpy\0", "import")
            dest = "memcpy"
        bindings[name] = {"got": hex(va), "destination": dest}
    return bindings


def vote_sites(raw, dest):
    start, a, b, success, error, delta = VOTES[dest]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, start))
    require(sum(i.size for i in ins) == len(raw), "vote decode")
    calls = [k for k, i in enumerate(ins) if i.bytes[0] == 0xe8 and i.operands[0].imm == dest]
    require([ins[k].address for k in calls] == [a, b], "vote calls")
    x, y = calls
    require(all(ins[k+1].bytes == b"\x3c\x11" for k in calls), "status")
    require([(ins[k].mnemonic, ins[k].operands[0].imm) for k in (x+2, y+2, y+3)]
            == [("je", success), ("jne", error), ("jmp", success)]
            and ins[x+3].address == error and any(i.address == success for i in ins), "continuations")
    # The first path inverts a side bit. The second explicitly supplies zero.
    require(ins[x-5].bytes == bytes.fromhex("41f6d7") and ins[x-4].bytes == b"\x48\x81\xc3" + struct.pack("<I", delta)
            and b"".join(i.bytes for i in ins[x-3:x]) == bytes.fromhex("410fb6d783e2014889d9")
            and ins[y-6].bytes == b"\x48\x81\xc5" + struct.pack("<I", delta)
            and b"".join(i.bytes for i in ins[y-5:y]) == bytes.fromhex("4889df4c89fe31d24889e94d89f0"),
            "side and context")
    return [hex(a), hex(b)]


def check(va, body, fields, target):
    require(fields == FIELDS, "source RELA")
    require(len(target) == len(body) == 142, "extent")
    masks = []
    for off, kind, addend, name in fields:
        require(body[off-2:off+4] == b"\xff\x15" + bytes(4), "unplaced call")
        slot = va + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(slot == SLOTS[name], "callee")
        masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
    metrics = compare(body, target, masks)
    require(metrics["equal_non_relocation_bytes"] == 130 and metrics["relocation_qualified"], "body")
    return masks, metrics


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        require(str(exc) == reason, f"unexpected rejection {exc}")
        return
    raise ValueError(f"accepted corruption: {reason}")


def main(save):
    image = load_image(expected=SHA)
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    (ROOT / "work").mkdir(exist_ok=True)
    body, fields = build()
    require((body, fields) == build(), "two clean builds")
    bindings = slots(image)
    print("Two clean Cargo builds agree", digest(body))
    print(bindings)
    records = []
    for va, (caller, a, b, *_) in VOTES.items():
        start, end = image.exact_fde(caller)
        require(end - start == 44573, "vote extent")
        pos = image.offset(start)
        vote = image.blob[pos:pos+end-start]
        sites = vote_sites(vote, va)
        for site in (a, b):
            bad = bytearray(vote)
            bad[site+6-start] ^= 1
            reject("status", vote_sites, bad, va)
        require(image.exact_fde(va) == (va, va + len(body)), "wrapper FDE")
        pos = image.offset(va)
        target = image.blob[pos:pos+len(body)]
        masks, metrics = check(va, body, fields, target)
        operands = {i for off, *_ in fields for i in range(off, off+4)}
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            reject("callee" if i in operands else "body", check, va, body, fields, bad)
        for i, (off, kind, addend, name) in enumerate(fields):
            other = fields[(i+1) % len(fields)][3]
            renamed = fields.copy()
            renamed[i] = off, kind, addend, other
            reject("source RELA", check, va, body, renamed, target)
            bad = bytearray(target)
            struct.pack_into("<i", bad, off, SLOTS[other] - va - off - 4)
            reject("callee", check, va, body, fields, bad)
        print(hex(va), sites, metrics)
        print("Rejected 142 single-byte mutations, 3 swapped slots, 3 renamed symbols, 2 status changes")
        records.append(dict(start=va, end=va+len(body), source_offset=0, source_body_sha256=digest(body),
                            target_body_sha256=digest(target), target_hex=target.hex(), relocations=masks,
                            symbols=[f[3] for f in fields], comparison=metrics, caller=hex(caller), sites=sites))
    proof = dict(target_sha256=SHA, rust_sha256=digest(SOURCE.read_bytes()), bindings=bindings, records=records)
    for name, data in [("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", body.hex())]:
        path = HERE / name
        if save:
            path.write_text(data + "\n", encoding="utf-8")
        require(path.read_text(encoding="utf-8") == data + "\n", "archive " + name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
