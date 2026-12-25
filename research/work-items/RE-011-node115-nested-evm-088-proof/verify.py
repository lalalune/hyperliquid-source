"""Offline, read-only placement and cleanup proof. Run from repository root."""
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
BASE = 0x38e3b40
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PEERS = Path("research/work-items/RE-011-node115-evm-identity-batch-2")
BUILD = Path("work/088build")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_callback():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    print(version, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    subprocess.run(("cargo +1.95.0 rustc -j2 --release --offline --locked --lib "
                    "--crate-type cdylib --manifest-path src/node115-l1-block-number-precompile/"
                    "Cargo.toml --target-dir work/088build -- -C save-temps").split(), check=True)
    obj, = (BUILD / "release/deps").glob(
        "node115_l1_block_number_precompile.node115_l1_block_number_precompile.*-cgu.0.rcgu.o")
    dep, = obj.parent.glob("node115_read_admission-*.d")
    assert "admission/lib.rs" in dep.read_text()
    before = obj.with_suffix(".no-opt.bc").read_bytes()
    child, = set(re.findall(rb"_ZN22node115_read_admission12input_charge17h[0-9a-f]{16}E", before))
    assert child not in obj.read_bytes()
    print("admission/lib.rs parent no-opt symbol", child.decode(), "absent in optimized object")
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_machine"] == "EM_X86_64"
        section, = [s for s in elf.iter_sections() if s.name.startswith(".text.")
                    and "15l1_block_number17h" in s.name]
        rel = elf.get_section_by_name(".rela" + section.name)
        symbols = elf.get_section(rel["sh_link"])
        fields = {}
        for r in rel.iter_relocations():
            name = symbols.get_symbol(r["r_info_sym"]).name
            # Peer records strip the Rust legacy hash from bytes symbols.
            key = re.sub(r"17h[0-9a-f]{16}E$", "E", name)
            print("RELA", hex(r["r_offset"]), r["r_info_type"], r["r_addend"], name)
            fields[r["r_offset"]] = (key, r["r_info_type"], r["r_addend"])
        assert len(fields) == rel.num_relocations() == 11
        return section.data(), fields, elf.get_section_by_name(
            ".gcc_except_table" + section.name[5:]).data()


def read_va(addr, n):
    off, = target.address_offsets(addr, n)
    return image[off:off+n]


def signed(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


def fde(start, size):
    end, addr, lsda = index[start]
    data = read_va(addr, 21)
    cie = addr + 4 - signed(data, 4)
    assert read_va(cie + 4, 15) == bytes.fromhex("00000000017a504c5200017810079b")
    assert read_va(cie + 23, 2) == b"\x1b\x1b"  # pcrel sdata4 for LSDA and initial PC
    assert addr + 8 + signed(data, 8) == start
    assert signed(data, 12) == size == end - start
    assert data[16] == 4 and addr + 17 + signed(data, 17) == lsda
    print("FDE", hex(addr), hex(start), size, "LSDA", hex(lsda))
    return lsda


def peer_predictions(fields):
    required = set(fields.values())
    assert len(required) == 8
    body = (PEERS / "body.bin").read_bytes()
    predictions = {}
    for row in json.loads((PEERS / "records.json").read_text())["records"]:
        start = row["start"]
        if start not in (0x38df640, 0x38e3cf0, 0x38e7c90):
            continue
        n = row["end"] - start
        fde(start, n)
        assert row["end"] <= BASE or start >= BASE + 429
        assert relative[int(row["dispatch_row"], 16) + 24] == start
        obj = body[row["source_offset"]:][:n]
        linked = read_va(start, n)
        assert digest(obj) == row["source_body_sha256"]
        assert digest(linked) == row["target_body_sha256"]
        covered = set()
        slots = {}
        for r in row["relocations"]:
            off = r["offset"]
            assert r["width"] == 4 and obj[off:off+4] == bytes(4)
            covered.update(range(off, off+4))
            key = (r["symbol"], r["kind"], r["addend"])
            if key in required:
                slot = start + off + signed(linked, off) - r["addend"]
                assert slots.setdefault(key, slot) == slot
        assert all(i in covered or a == b for i, (a, b) in enumerate(zip(obj, linked)))
        assert slots.keys() == required and len(set(slots.values())) == 8
        predictions[start] = slots
    assert len(predictions) == 3 and all(s == slots for s in predictions.values())
    return slots


def check_fields(raw, linked, fields, slots, verbose=False):
    assert len(raw) == len(linked) == 429
    covered = set()
    for off, key in fields.items():
        symbol, kind, addend = key
        assert kind in (4, 9) and addend == -4 and raw[off:off+4] == bytes(4)
        expected = slots[key] + addend - (BASE + off)
        assert signed(linked, off) == expected, "peer prediction"
        covered.update(range(off, off+4))
        if verbose:
            print(hex(off), symbol, hex(slots[key]), struct.pack("<i", expected).hex())
    diff = {i for i, (a, b) in enumerate(zip(raw, linked)) if a != b}
    assert diff == covered and len(diff) == 44, "raw comparison"
    if verbose:
        print("raw equal 385/429, predicted 44/44, unexplained 0")


def helper_edges(slots):
    edges = {}
    for (name, kind, _), slot in slots.items():
        if kind == 4:
            stub = next(MD.disasm(read_va(slot, 6), slot))
            assert stub.mnemonic == "jmp" and stub.op_str.startswith("qword ptr [rip")
            got = slot + stub.size + stub.operands[0].mem.disp
            rel = target.get_section_by_name(".rela.plt")
            entry, = [r for r in rel.iter_relocations() if r["r_offset"] == got]
            assert entry["r_info_type"] == 7
            assert target.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == name
            print("PLT", hex(slot), hex(got), name)
        else:
            dest = relative[slot]
            edges[name] = dest
            assert "VTABLE" in name or dest in index
            print("RELATIVE", hex(slot), hex(dest), name)
    for parity in ("odd", "even"):
        table, = [v for k, v in edges.items() if parity.upper() + "_VTABLE" in k]
        drop, = [v for k, v in edges.items() if parity + "_drop" in k]
        assert relative[table + 32] == drop
        print(parity, "drop", hex(table + 32), "->", hex(drop))


def cleanup(data, code):
    assert data[:4] == bytes([255, 255, 1, len(data)-4])
    stream = iter(data[4:])

    def uleb():
        result = shift = 0
        while True:
            b = next(stream)
            result |= (b & 127) << shift
            if b < 128:
                return result
            shift += 7

    rows = [[uleb() for _ in range(4)] for _ in range(3)]
    assert list(stream) == []
    assert rows == [[0, 384, 0, 0], [384, 16, 402, 0], [400, 29, 0, 0]], "landing pad"
    ins = {i.address: i for i in MD.disasm(code, BASE)}
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    print("admission CFG")
    for a, i in ins.items():
        if BASE+14 <= a < BASE+48:
            print(hex(a), i.mnemonic, i.op_str)
    assert [ins[BASE+x].mnemonic for x in (0x15, 0x2e)] == ["ja", "jbe"]
    assert [ins[BASE+x].operands[0].imm-BASE for x in (0x15, 0x2e)] == [0x30, 0x57]
    for call, fail in [(0x6a, 0x170), (0x81, 0x180)]:
        assert ins[BASE+call].mnemonic == "call"
        assert ins[BASE+call+6].op_str == "rax, rax"
        branch = ins[BASE+call+9]
        assert branch.mnemonic == "je" and branch.operands[0].imm == BASE+fail
        assert ins[BASE+fail+10].mnemonic == "call"
    assert ins[BASE+0x79].op_str == "rbx, rax"
    pad = [i for a, i in ins.items() if a >= BASE + rows[1][2]]
    assert [(i.mnemonic, i.op_str) for i in pad if i.mnemonic != "call"] == [
        ("mov", "r14, rax"), ("mov", "esi, 0x20"), ("mov", "rdi, rbx"),
        ("xor", "edx, edx"), ("mov", "rdi, r14")]
    assert [i.address-BASE for i in pad if i.mnemonic == "call"] == [0x19f, 0x1a8]
    print("LSDA", data.hex(), rows)
    for i in pad:
        print(hex(i.address), i.mnemonic, i.op_str)


def reject(label, reason, fn, *args):
    try:
        fn(*args)
    except AssertionError as e:
        assert str(e) == reason
        print("rejected", label, reason)
        return
    raise AssertionError(label)


with open("artifacts/node/115/hl-node", "rb") as binary:
    image = binary.read()
    assert digest(image) == SHA
    print("node115", SHA)
    target = ELFFile(binary)
    index = {}
    for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        a, b, _, _, f, _, ls, _ = line.split("\t")
        index[int(a, 16)] = (int(b, 16), int(f, 16), int(ls or "0", 16))
    relative = {r["r_offset"]: r["r_addend"] for r in
                target.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    assert relative[0x646e638] == BASE
    raw, fields, table = compile_callback()
    print("compiler .text", raw.hex())
    assert raw == (PEERS.parent / "RE-011-node115-evm-identity-batch-1/body.bin").read_bytes()
    assert fields[0x17c] == fields[0x18c] and fields[0x17c][0].endswith("handle_error")
    assert fields[0x6c][0] == fields[0x83][0] == "_rjem_malloc"
    assert fields[0x1a1][0] == "_rjem_sdallocx" and fields[0x1a9][0] == "_Unwind_Resume"
    slots = peer_predictions(fields)
    helper_edges(slots)
    addr = fde(BASE, len(raw))
    linked = read_va(BASE, len(raw))
    check_fields(raw, linked, fields, slots, True)
    actual = read_va(addr, len(table))
    assert actual == table and addr + len(table) == index[BASE+432][2]
    cleanup(actual, linked)
    damaged = bytearray(linked)
    damaged[0x1a9] ^= 1
    reject("resume displacement", "peer prediction", check_fields, raw, damaged, fields, slots)
    damaged = bytearray(actual)
    damaged[12] ^= 1
    reject("cleanup offset", "landing pad", cleanup, damaged, linked)
