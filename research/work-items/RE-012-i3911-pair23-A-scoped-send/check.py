"""RE-012 #3911. Complete x86-64 sender objects against the authenticated ELF."""
from hashlib import sha256
import json
import mmap
from pathlib import Path
import re
import runpy
from struct import unpack_from
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
WORK = Path("research/work-items")
OLD = WORK / "RE-012-i3911-metered-send"
UNWIND = runpy.run_path(str(WORK / "RE-001-node115-residual-collection-drops/check.py"))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
# Sender VA: type, find_block, release, complete extent, shared success block.
CASES = {
    0x2CEDA40: ("Task", 0x2CD0010, 0x2C995F0, 525, 406),
    0x2CEDC50: ("PeerView", 0x2CD0390, 0x2CA03A0, 424, 326),
    0x2CEDF60: ("Stored", 0x2CCFC90, 0x2C9B1B0, 422, 326),
}
ABORT, PANIC, COPY, RESUME = 0x64E02E8, 0x64DF4C0, 0x64DF508, 0x63F0A50


def digest(b):
    return sha256(b).hexdigest()


def objects(directory):
    rows = {}
    for path in sorted(directory.glob("probe.probe.*.rcgu.o")):
        with path.open("rb") as fp:
            elf = ELFFile(fp)
            assert elf.header.e_machine == "EM_X86_64"
            symbols = elf.get_section_by_name(".symtab")
            for s in symbols.iter_symbols():
                if not s["st_size"] or "11send_status" not in s.name or "reify" in s.name:
                    continue
                assert s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0
                sec = elf.get_section(s["st_shndx"])
                assert sec.data_size == s["st_size"]
                rel = elf.get_section_by_name(".rela" + sec.name)
                assert rel["sh_info"] == s["st_shndx"]
                fields = [dict(offset=r["r_offset"], kind=r["r_info_type"],
                               addend=r["r_addend"], symbol=re.sub(r"\.llvm\.[0-9]+$", "",
                                             symbols.get_symbol(r["r_info_sym"]).name))
                          for r in rel.iter_relocations()]
                pc, = [a for a, (label, *_) in CASES.items() if label in s.name]
                assert pc not in rows
                rows[pc] = dict(symbol=s.name, body=sec.data().hex(), fields=fields,
                                unwind=UNWIND["object_unwind"](elf, s))
    assert rows.keys() == CASES.keys()
    return rows


def target(elf, image, old):
    def read(va, n):
        off, = elf.address_offsets(va, n)
        return image[off:off+n]

    relatives = {}
    imports = {}
    sec = elf.get_section_by_name(".rela.dyn")
    names = elf.get_section(sec["sh_link"])
    for offset in range(sec["sh_offset"], sec["sh_offset"] + sec.data_size, 24):
        slot, info, add = unpack_from("<QQq", image, offset)
        if info == 8:
            relatives[slot] = add
        elif info & 0xffffffff == 6:
            imports[slot] = names.get_symbol(info >> 32).name
    assert imports[COPY] == "memcpy"
    assert relatives[ABORT] == 0x5C9B050 and relatives[PANIC] == 0x1680CAB
    UNWIND["check_unwind_slots"](elf, image, relatives)
    for x in old["callers"]:
        raw = read(x["lea"], x["call"] + 5 - x["lea"])
        assert raw.hex() == x["raw"] and raw[-5] == 0xe8
        assert x["call"] + 5 + unpack_from("<i", raw, len(raw)-4)[0] == x["dest"]
        assert x["dest"] in CASES
        loc = x["location"]
        assert raw[:3] == b"\x48\x8d\x15" and x["lea"] + 7 + unpack_from("<i", raw, 3)[0] == loc
        size, line, col = unpack_from("<QII", read(loc+8, 16))
        assert [read(relatives[loc], size).decode(), line, col] == x["source"]
    assert len(old["callers"]) == 5
    return read


def bind(pc, native, source, fields):
    label, block, drop, size, success = CASES[pc]
    assert len(native) == len(source) == size
    # The only dynamic call is the waker. It has no relocation.
    calls = [i for i in MD.disasm(native, pc) if i.mnemonic == "call"]
    wake, = [i for i in calls if i.bytes == b"\xff\x50\x08"]
    assert wake.address == pc + (334 if label == "Task" else 286)
    assert native[success:success+3] == b"\xb0\x05\xeb"
    jumps = [(i.mnemonic, i.op_str) for i in MD.disasm(native, pc)
             if i.address in (wake.address-2, wake.address+3)]
    assert jumps == [("je", hex(pc+success)), ("jmp", hex(pc+success))]
    endpoints = [COPY, COPY, block, COPY, COPY, COPY] if label == "PeerView" else [block]
    endpoints += [drop, ABORT, drop, RESUME, PANIC]
    keys = {block: "10find_block", drop: "4drop" if label == "Stored" else "13drop_in_place",
            COPY: "memcpy", RESUME: "_Unwind_Resume", ABORT: "process5abort",
            PANIC: "panic_in_cleanup"}
    bindings, covered = [], set()
    for call, field, dest in zip((i for i in calls if i != wake), fields, endpoints, strict=True):
        off = call.address + call.size - 4 - pc
        indirect = dest in (COPY, ABORT, PANIC)
        assert call.bytes[:-4] == (b"\xff\x15" if indirect else b"\xe8")
        assert (field["offset"], field["kind"], field["addend"]) == (off, 9 if indirect else 4, -4)
        assert pc + off + 4 + unpack_from("<i", native, off)[0] == dest
        assert keys[dest] in field["symbol"] and source[off:off+4] == bytes(4)
        if dest in (block, drop):
            assert label in field["symbol"]
        bindings.append(dict(**field, destination=dest))
        covered.update(range(off, off+4))
    assert len(covered) == 4 * len(fields)
    assert len({r["symbol"] for r in bindings if r["destination"] == drop}) == 1
    assert all(i in covered or a == b for i, (a, b) in enumerate(zip(native, source)))
    return bindings, covered


def verify(first, second):
    old = json.loads((OLD / "records.json").read_text(encoding="utf-8"))
    assert old["target_sha256"] == DIGEST
    rows = objects(first / "scoped")
    assert rows == objects(second / "scoped")
    controls = {k: objects(first/k) for k in ("unscoped", "live", "implicit")}
    result, bodies = [], []
    with open("artifacts/node/115/hl-node", "rb") as fp, mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as img:
        assert digest(img) == DIGEST
        print("RE-012 #3911 Linux x86-64 node #115", DIGEST)
        elf = ELFFile(fp)
        read = target(elf, img, old)
        print("5 caller sites and locations, memcpy, abort, panic and resume slots verified")
        for before in old["records"]:
            pc, frame = before["start"], before["fde"]
            label, _, _, size, _ = CASES[pc]
            # The prior record supplies coordinates only. Decode the FDE again.
            fde = frame["fde"]
            start, extent, augmentation, lsda = unpack_from("<iIBi", read(fde+8, 13))
            assert (fde+8+start, extent, augmentation, fde+17+lsda) == (pc, size, 4, frame["lsda"])
            native = read(pc, size)
            assert native.hex() == before["target"]
            unit = rows[pc]
            body = bytes.fromhex(unit["body"])
            bindings, masked = bind(pc, native, body, unit["fields"])
            unwind = UNWIND["check_unwind"](img, elf, frame, unit["unwind"])
            # Mutate every unmasked source position and every native rel32 destination.
            rejected = 0
            for i in [i for i in range(size) if i not in masked] + [r["offset"] for r in bindings] + [size]:
                src, dst = bytearray(body), bytearray(native)
                if i == size:
                    src.pop()
                elif i in masked:
                    dst[i] ^= 1
                else:
                    src[i] ^= 1
                try:
                    bind(pc, bytes(dst), bytes(src), unit["fields"])
                except AssertionError:
                    rejected += 1
                else:
                    raise ValueError(f"accepted mutation at {pc:#x}+{i}")
            assert rejected == size - len(masked) + len(bindings) + 1
            other = {tag: ctl[pc] for tag, ctl in controls.items()}
            for tag, ctl in other.items():
                alt = bytes.fromhex(ctl["body"])
                assert alt != body
                ctl["length"] = len(alt)
                if len(alt) == size:
                    ctl["raw_equal"] = sum(a == b for a, b in zip(native, alt))
            assert other["implicit"]["length"] == size
            assert other["live"]["length"] == other["unscoped"]["length"] == size + (3 if label == "Task" else 0)
            raw = sum(a == b for a, b in zip(native, body))
            clean = size - len(masked)
            print(f"{pc:#x} {label} size={size} raw={raw} unmasked={clean}/{clean} "
                  f"fields={len(bindings)} LSDA={len(unwind['lsda_hex'])//2} CFI=equal rejected={rejected}")
            result.append(dict(start=pc, end=pc+size, symbol=unit["symbol"], target=native.hex(),
                               target_sha256=digest(native), source_sha256=digest(body), offset=sum(map(len, bodies)),
                               length=size, raw_equal=raw, unmasked_equal=clean, relocations=bindings,
                               unwind=unwind, corruptions_refused=rejected, alternatives=other))
            bodies.append(body)
    assert len(result) == len(CASES)
    print("Two independent scoped builds agree. Three alternatives retained for each sender.")
    return dict(target_sha256=DIGEST, callers=old["callers"], rows=result), bodies


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    data, raw = verify(Path(sys.argv[1]), Path(sys.argv[2]))
    for name, contents in [("records.json", json.dumps(data, indent=2)+"\n"),
                           ("rebuilt.hex", "".join(b.hex()+"\n" for b in raw))]:
        file = PACKET / name
        if sys.argv[3:] == ["--write"]:
            file.write_text(contents, encoding="utf-8")
        else:
            assert file.read_text(encoding="utf-8") == contents, name
        print(digest(contents.encode()), name)
