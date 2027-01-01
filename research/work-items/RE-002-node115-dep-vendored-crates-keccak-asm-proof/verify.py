"""Static RE-002 replay. Run from repository root with the pinned archives."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/keccak-asm/src/state.rs"
CASES = {
    0x1435bd0: "short", 0x144aca0: "short", 0x467eee0: "short",
    0x5bd6a30: "short", 0x144fe30: "slice", 0x467ed80: "vec_ref",
}
LOCATION = 0x63f6008
PANIC = "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_sub_overflow"
SLOTS = {
    "KECCAK_ASM_SHA3_absorb": (0x64df7c8, 0x633a380),
    "KECCAK_ASM_SHA3_squeeze": (0x64df7d0, 0x633a460),
    PANIC: (0x64df848, 0x1681e40),
    "memcpy": (0x64df508, None), "memset": (0x64df750, None),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return json.loads((HERE.parent / ("RE-002-" + name)).read_text(), object_pairs_hook=_strict_object_pairs_262_2234)


def sources():
    groups = {}
    for line in (HERE / "pins.sha256").read_text().splitlines():
        digest, name = line.split()
        archive = Path("work/kpins") / name
        raw = archive.read_bytes()
        assert sha(raw) == digest
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            data = t.extractfile(archive.stem + "/src/state.rs").read()
            rev = json.load(t.extractfile(archive.stem + "/.cargo_vcs_info.json"), object_pairs_hook=_strict_object_pairs_262_2234)["git"]["sha1"]
        print(archive.stem, rev, sha(data))
        groups.setdefault(data, []).append(archive.stem)
    eligible = []
    for data, names in groups.items():
        [(line, col)] = [(n, row.index(b"bsz - num") + 1)
                         for n, row in enumerate(data.splitlines(), 1)
                         if b"memset(" in row and b"bsz - num" in row]
        print(names, "finalize", line, col)
        if (line, col) == (113, 40):
            eligible.append(data)
            assert names == [f"keccak-asm-0.1.{i}" for i in range(5, 9)]
    [state] = eligible
    return state


def build(state):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
        (root / "state.rs").write_bytes(state)
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-O",
               "-C", "overflow-checks=y", "--emit=obj", "-A", "dead_code",
               "--remap-path-prefix=state.rs=" + PATH.decode(), "probe.rs"]
        print(" ".join(cmd))
        subprocess.run(cmd, cwd=root, check=True)
        return ELFFile(io.BytesIO((root / "probe.o").read_bytes()))


def check_slots(elf):
    rela = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rela["sh_link"])
    rows = {r["r_offset"]: r for r in rela.iter_relocations()}
    for name, (slot, addr) in SLOTS.items():
        r = rows[slot]
        if addr is None:
            assert r["r_info_type"] == 6 and r["r_addend"] == 0
            assert symbols.get_symbol(r["r_info_sym"]).name == name
        else:
            assert r["r_info"] == 8 and r["r_addend"] == addr
        print(hex(slot), name, hex(addr) if addr else "GLOB_DAT")
    assert rows[LOCATION]["r_info"] == 8 and rows[LOCATION]["r_addend"] == 0x43fdc1


def place(obj, name, va, location):
    code = bytearray(obj.get_section_by_name(".text." + name).data())
    rel = obj.get_section_by_name(".rela.text." + name)
    syms = obj.get_section(rel["sh_link"])
    refs = {}
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        assert r["r_addend"] == -4 and not sym["st_value"]
        if r["r_info_type"] == 2:
            sec = obj.get_section(sym["st_shndx"])
            assert sec.data() == location
            [ptr] = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
            assert ptr["r_info_type"] == 1 and ptr["r_offset"] == 0
            path = syms.get_symbol(ptr["r_info_sym"])
            pos = path["st_value"] + ptr["r_addend"]
            assert obj.get_section(path["st_shndx"]).data()[pos:pos+len(PATH)] == PATH
            dest = LOCATION
        else:
            assert r["r_info_type"] == 9 and sym["st_shndx"] == "SHN_UNDEF"
            dest = SLOTS[sym.name][0]
        struct.pack_into("<i", code, off, dest + r["r_addend"] - (va + off))
        refs[va + off] = dest
    assert len(refs) == 7 and set(refs.values()) == {LOCATION, *(v[0] for v in SLOTS.values())}
    return bytes(code), refs


def cfg(body, va, refs):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    seen, pending, found = set(), [va], {}
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        nxt = pc + i.size
        if i.mnemonic == "ret":
            assert nxt == va + len(body)
            continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            pending.append(i.operands[0].imm)
            if i.mnemonic == "jmp":
                continue
        if i.mnemonic == "call" or (i.mnemonic == "lea" and i.disp_offset and
                                    i.operands[1].mem.base == cs.x86.X86_REG_RIP):
            assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
            dest = nxt + i.disp
            found[pc + i.disp_offset] = dest
            if dest == SLOTS[PANIC][0]:
                continue
        pending.append(nxt)
    assert seen == set(ins) and found == refs
    return len(seen)


def main():
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(raw) == SHA
    print("RE-002 #115", SHA)
    elf = ELFFile(io.BytesIO(raw))
    assert elf["e_machine"] == "EM_X86_64"
    inv = packet("node115-vendor-inventory/inventory.json")
    [row] = [x for x in inv["vendored"] if x["directory"] == "keccak-asm"]
    assert row["source_files"] == ["src/state.rs"] and row["version_in_path"] is None
    facts = packet("build-provenance/provenance-115.json")["facts"]
    [fact] = [x for x in facts if x["key"] == "crate.z_vendor_dir"
              and x["value"]["dir"] == "keccak-asm"]
    assert fact["value"]["version_in_path"] is None
    assert raw.count(PATH) == 1 and raw.index(PATH) == 0x43fdc1
    assert int(fact["evidence"]["file_offset"], 16) == raw.index(PATH) + PATH.index(b"z_vendor")
    check_slots(elf)

    def read(section, va, size):
        sec = elf.get_section_by_name(section)
        delta = va - sec["sh_addr"]
        assert 0 <= delta <= sec["sh_size"] - size
        off = sec["sh_offset"] + delta
        return raw[off:off+size]

    assert read(".rodata", 0x43fdc1, len(PATH)) == PATH
    loc = read(".data.rel.ro", LOCATION, 24)
    assert loc == struct.pack("<QQII", 0, len(PATH), 113, 40)
    native = read(".text", 0x633a000, 1613)
    assert sha(native) == "67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875"
    assert native == (HERE.parent / "RE-002-node115-keccak-native-link/linked-text.bin").read_bytes()
    print("native", sha(native), "location", loc.hex())
    obj = build(sources())
    prior = packet("node115-thinlto-external-slots-link/linked-comparison.json")
    assert prior["target_sha256"] == SHA
    with open("work/index/node-115-fde.tsv") as f:
        frames = {int(x["start_va"], 16): int(x["fde_va"], 16)
                  for x in csv.DictReader(f, delimiter="\t")}
    prior_file = HERE.parent / "RE-002-node115-thinlto-external-slots-link/linked-code.bin"
    prior_bytes = prior_file.read_bytes()
    total = old = fresh = 0
    for va, name in CASES.items():
        fde = frames[va]
        cie, disp, size = struct.unpack("<IiI", read(".eh_frame", fde + 4, 12))
        assert fde + 4 - cie == 0xca6ed8 and fde + 8 + disp == va
        target = read(".text", va, size)
        code, refs = place(obj, name, va, loc)
        [prev] = [r for r in prior["records"] if r["start"] == va and r["end"] == va + size]
        assert sha(target) == prev["target_body_sha256"]
        start = prev["source_offset"]
        placed = bytearray(prior_bytes[start:start + size])
        assert sha(placed) == prev["source_body_sha256"]
        assert len(code) == size
        assert sorted(refs) == sorted(va + i for i in
                                      prev["placed"] + [r["offset"] for r in prev["relocations"]])
        # Bind the retained ThinLTO source independently of the captured code.
        for r in prev["relocations"]:
            off = r["offset"]
            dest = refs[va + off]
            assert r["kind"] == (2 if dest == LOCATION else 9)
            assert r["width"] == 4 and r["addend"] == -4
            assert placed[off:off+4] == bytes(4)
            struct.pack_into("<i", placed, off, dest + r["addend"] - (va + off))
        assert bytes(placed) == target
        if name == "vec_ref":
            words, other_refs = place(obj, "words", va, loc)
            assert other_refs == refs and words == code and code != target
            diffs = [i for i in range(size) if code[i] != target[i]]
            print("fresh vec_ref and words", sha(code), "differ at", diffs)
            assert cfg(code, va, refs) == cfg(target, va, refs)
        else:
            assert code == target
            fresh += size
        count = cfg(target, va, refs)
        print(hex(va), name, "fde", hex(fde), "instructions", count,
              "prior", prev["after"], "ThinLTO exact", size, sha(placed))
        total += size
        old += prev["after"]
        if va == 0x1435bd0:
            corrupt = bytearray(target)
            off = min(refs) - va
            corrupt[off] ^= 8
            try:
                cfg(corrupt, va, refs)
            except AssertionError:
                print("rejected changed absorb slot at", hex(va + off))
            else:
                raise AssertionError("corrupt call passed")
    print("fresh exact whole bodies", fresh)
    print("previous", old, "placed", total, "gain", total - old)


if __name__ == "__main__":
    main()
