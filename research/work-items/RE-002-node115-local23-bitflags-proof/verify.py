"""Static node #115 evidence and independent native bitflags comparison."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = Path("research/work-items/RE-002-node115-revm-journal-entry-revert")
CAT = Path("research/byte-windows/dep-vendored-revm-journal-entry-revert.json")
OLD = Path("src/node115-db/vendor/bitflags-1.3.2")
NEW = Path("src/node115-l1-block-number-precompile/vendor/bitflags-2.13.2")
REVERT = 0x5be3400


def require(ok, context):
    if not ok:
        raise ValueError(context)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(body):
    w, = [w for w in json.loads(CAT.read_bytes())["windows"] if w["start"] == REVERT]
    src = w["source"]
    data = Path(src["path"]).read_bytes()
    ref = data[src["offset"]:src["offset"] + src["length"]]
    require(len(ref) == len(body) == w["end"] - REVERT, "extent")
    require(digest(body) == w["target_body_sha256"], "target hash")
    require(digest(ref) == src["body_sha256"], "source hash")
    print("target", digest(body), "relaxed source", digest(ref))
    records = json.loads((PRIOR / "records.json").read_bytes())
    record, = [r for r in records["records"] if r["start"] == REVERT]
    require(records["target"]["sha256"] == SHA and record["id"] == w["id"], "identity")
    mask = set()
    for r in record["relocations"]:
        p = r["offset"]
        require(r["width"] == 4 and 0 <= p <= len(ref)-4, "relocation range")
        mask.update(range(p, p+4))
    diff = {i for i, (a, b) in enumerate(zip(body, ref)) if a != b}
    require(len(mask) == 236 and len(diff) == 200 and diff <= mask, "raw comparison")
    print("revert raw equal 1665/1865, 200 differences inside 59x4 fields, outside 0")
    for off, dst in [(26, 0x942248), (0x1c3, 0x5be2230), (0x239, 0x5be2230)]:
        r, = [r for r in record["relocations"] if r["offset"] == off]
        require(r["addend"] == -4 and r["kind"] == (2 if off == 26 else 4), "kind")
        require(("JournalEntry" if off == 26 else "get_mut") in r["symbol"], "symbol")
        value = dst + r["addend"] - (REVERT + off)
        require(struct.pack("<i", value) == body[off:off+4], "placement")
        print(f"rel32 {REVERT+off:#x} -> {dst:#x} {value:+d}")


def inspect():
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "ELF digest")
        print("node115", SHA)
        elf = ELFFile(f)
        require(elf["e_machine"] == "EM_X86_64", "ISA")

        def read(name, va, n):
            s = elf.get_section_by_name(name)
            off = va - s["sh_addr"]
            require(0 <= off <= s["sh_size"] - n, name)
            f.seek(s["sh_offset"] + off)
            return f.read(n)

        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        md.detail = True
        ins = {}
        for fde, start, size in [(0x1299888, 0x43234e0, 910),
                                 (0x1299790, 0x4322f30, 476),
                                 (0x13c8f34, REVERT, 1865)]:
            delta, extent = struct.unpack("<iI", read(".eh_frame", fde+8, 8))
            require((fde+8+delta, extent) == (start, size), "pcrel FDE")
            body = read(".text", start, size)
            decoded = list(md.disasm(body, start))
            require(sum(i.size for i in decoded) == size, "decode")
            ins.update((i.address, i) for i in decoded)
            print(f"fde {fde:#x} [{start:#x},{start+size:#x})", digest(body))
            if start == REVERT:
                compare(body)

        def rip(addr):
            i = ins[addr]
            mem = i.operands[-1].mem
            require(mem.base == cs.x86.X86_REG_RIP, "rip")
            return addr+i.size+mem.disp

        rel = {p: a for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(
            ".rela.dyn").data()) if t == 8}
        slot = rip(0x4322fe5)
        require(slot == 0x64e6d68 and rel[slot] == REVERT, "revert slot")
        table = rip(0x5be3417)
        require(table == 0x942248, "dispatch")
        print(f"call 0x4323047 via RELATIVE {slot:#x} -> {rel[slot]:#x}")
        for tag, entry, fail, line, col in [(7, 0x5be361d, 0x5be3a67, 384, 60),
                                            (2, 0x5be358e, 0x5be3acf, 326, 41)]:
            cell = table+4*tag
            require(table+struct.unpack("<i", read(".rodata", cell, 4))[0] == entry, "tag")
            loc = rip(fail)
            length, ln, column = struct.unpack("<QII", read(".data.rel.ro", loc+8, 16))
            require((length, ln, column) == (89, line, col), "location")
            path = read(".rodata", rel[loc], length)
            require(path.endswith(b"z_vendor/revm-context-interface/src/journaled_state/entry.rs"), "file")
            print(f"tag {tag} cell {cell:#x} -> {entry:#x}, null path {loc:#x} -> entry.rs:{ln}:{col}")

    # Raw slices retain the register transfers and address copies for review.
    for a, b in [(0x4323538, 0x4323553), (0x4323581, 0x432358b),
                 (0x43235af, 0x432360e), (0x4323646, 0x4323690),
                 (0x43237f4, 0x4323801), (0x4322f47, 0x4322f52),
                 (0x4322fd1, 0x4322fec), (0x4322ff0, 0x4323053),
                 (0x5be3411, 0x5be3427), (0x5be358e, 0x5be35dc),
                 (0x5be361d, 0x5be3659)]:
        raw = bytearray()
        cursor = a
        while cursor < b:
            raw.extend(ins[cursor].bytes)
            cursor += ins[cursor].size
        require(cursor == b, "slice")
        print(f"{a:x}", raw.hex())

    def immediate(addr, op):
        i = ins[addr]
        require(i.mnemonic == op and i.operands[-1].type == cs.CS_OP_IMM, hex(addr))
        return i.operands[-1].imm

    for addr, op, dest in [
        (0x4323542, "call", 0x3ed7e80), (0x4323589, "je", 0x43235af),
        (0x4323653, "jne", 0x4323695), (0x43236f5, "jb", 0x43237f4),
        (0x43237fc, "call", 0x4322f30), (0x4323051, "jne", 0x4322ff0),
        (0x43235e6, "imul", 88), (0x4323667, "imul", 88), (0x432304d, "add", 88),
        (0x43235ea, "mov", 7), (0x432366b, "mov", 2),
        (0x5be35a1, "je", 0x5be35bc), (0x5be35b6, "je", 0x5be39e4),
        (0x5be35c2, "call", 0x5be2230), (0x5be3638, "call", 0x5be2230),
        (0x5be35ca, "je", 0x5be3acf), (0x5be3640, "je", 0x5be3a67)]:
        require(immediate(addr, op) == dest, hex(addr))
    for addr, index, disp in [(0x43235b9, 1, 140), (0x43235c9, 0, 140),
                              (0x4323602, 0, 21), (0x5be362e, 1, 21),
                              (0x4323646, 0, 140), (0x4323688, 0, 140),
                              (0x5be364a, 0, 140), (0x5be35d0, 0, 140)]:
        operand = ins[addr].operands[index]
        require(operand.size == 1 and operand.mem.disp == disp, "byte field")
    require(ins[0x43235c4].mnemonic == "not" and ins[0x4323000].mnemonic == "setae"
            and ins[0x5be364a].mnemonic == "and", "flag operations")
    return [immediate(a, op) for a, op in [
        (0x43235c7, "or"), (0x43235d0, "and"), (0x4323646, "test"),
        (0x4323688, "or"), (0x4322ffb, "cmp"), (0x5be35a7, "xor"),
        (0x5be35d0, "and"), (0x5be3646, "xor")]]


def probe(root):
    manifest = tomllib.loads((root / "Cargo.toml").read_text())["package"]
    require(root.name == "bitflags-" + manifest["version"] and manifest["name"] == "bitflags",
            "vendor manifest")
    if root == NEW:
        checks = json.loads((root / ".cargo-checksum.json").read_bytes())
        lock = tomllib.loads((PRIOR / "harness/Cargo.lock").read_text())
        def package(name):
            pkg, = [p for p in lock["package"] if p["name"] == name]
            return pkg
        context = package("revm-context-interface")
        state = package("revm-state")
        flags = package("bitflags")
        require(context["version"] == state["version"] == "41.0.0"
                and "revm-state" in context["dependencies"] and "bitflags" in state["dependencies"]
                and flags["version"] == manifest["version"]
                and flags["checksum"] == checks["package"], "comparison graph")
        for path in sorted((root / "src").rglob("*.rs")):
            require(digest(path.read_bytes()) == checks["files"][path.relative_to(root).as_posix()],
                    "vendor source checksum")
        print("comparison lock revm-context-interface -> revm-state -> bitflags", flags["checksum"])
    else:
        require(digest((root / "src/lib.rs").read_bytes()) ==
                "e6477688535ee326d27238aeedc9cb4320ac35b9d17a4deda09e0587b0ccdbd4", "old source")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libbitflags.rlib"
        exe = Path(tmp) / "probe"
        env = dict(os.environ, TMPDIR=str(Path(tmp).resolve()))
        subprocess.run(["rustc", "--edition="+manifest["edition"], "--crate-type=rlib",
                        "--crate-name", "bitflags", "-Awarnings", root / "src/lib.rs",
                        "-o", lib], env=env, check=True)
        subprocess.run(["rustc", "--edition=2021", Path(__file__).with_name("probe.rs"),
                        "--extern", "bitflags="+str(lib), "-o", exe], env=env, check=True)
        rows = subprocess.check_output([exe])
    require(len(rows) == 2048, "oracle length")
    print(root.name, "native rows", digest(rows))
    return rows


def sweep(fields, oracle):
    create, save, test, touch, threshold, suffix, clear, undo = fields
    # One-bit neighbours cover both qword ORs and the tail dword XOR.
    keys = [3] + [3 ^ (1 << bit) for bit in range(160)]
    errors = cases = skipped = 0
    for spec in (0, 2, 3, 4, 255):
        for key in keys:
            x, y, z = struct.unpack("<QQI", key.to_bytes(20, "big"))
            bypass = spec >= threshold and ((z ^ suffix) | x | y) == 0
            expected = spec >= 3 and key == 3
            for before in range(256):
                saved = (~before) & save
                status = before | create
                added = int(status & test == 0)
                if added:
                    status |= touch
                after = status
                if added and not bypass:
                    after &= clear
                skipped += added and bypass
                after &= saved ^ undo
                i = 8*before + 4*expected
                errors += bytes((saved, added, status, after)) != oracle[i:i+4]
                cases += 1
    return cases, skipped, errors


def main():
    fields = inspect()
    print("create save test touch spec tail clear undo", *(hex(v) for v in fields))
    new = probe(NEW)
    old = probe(OLD)
    require(old == new, "version comparison")
    cases, skipped, errors = sweep(fields, new)
    require((cases, skipped, errors) == (206080, 384, 0), "status comparison")
    print(f"each version: {cases} cases, {skipped} touch bypasses, {errors} mismatches")
    # Mutate the decoded XOR immediate only, after authentication.
    bad = fields.copy()
    bad[-1] ^= 1
    errors = sweep(bad, new)[2]
    require(errors == cases, "corrupt control escaped")
    print(f"control 0x5be3646 xor 0x7f -> 0x7e: {errors}/{cases} rejected")


if __name__ == "__main__":
    main()
