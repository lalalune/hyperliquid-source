"""Static node #115 unwind proof and separate native source probe."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DB = Path("src/node115-db")
VENDOR = DB / "vendor/twox-hash-2.1.5"
HERE = Path(__file__).parent


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read_at(elf, address, size):
    offset, = elf.address_offsets(address, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    check(len(data) == size, "short read")
    return data


def call_sites(data, base):
    stream = BytesIO(data)

    def unsigned():
        value = 0
        for shift in range(0, 64, 7):
            byte = stream.read(1)[0]
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("ULEB128 overflow")

    check(stream.read(3) == bytes.fromhex("ffff01"), "unexpected LSDA encoding")
    length = unsigned()
    check(stream.tell() + length == len(data), "table extent")
    rows = []
    while stream.tell() < len(data):
        start = base + unsigned()
        end = start + unsigned()
        landing = unsigned()
        rows.append((start, end, base + landing if landing else 0, unsigned()))
    return rows


def frame(binary, cfi, section, addr, start, end, lsda, pcs, depth, saved):
    fde = cfi._parse_entry_at(addr - section.address)
    check(fde["initial_location"] == start and fde["address_range"] == end-start
          and fde.lsda_pointer == lsda, "FDE binding")
    table = fde.get_decoded().table
    for pc in pcs:
        check(start <= pc < end, "PC outside FDE")
        row = [r for r in table if r["pc"] <= pc][-1]
        check((row["cfa"].reg, row["cfa"].offset) == (7, depth), "CFA")
        for i, reg in enumerate(saved, 1):
            check((row[reg].type, row[reg].arg) == ("OFFSET", -8*i), "saved register")
    body = read_at(binary, start, end-start)
    print(f"fde={addr:x} [{start:x},{end:x}) lsda={lsda or 0:x} CFA=rsp+{depth}",
          "saved@-8steps=" + ",".join(map(str, saved)), "sha256=" + sha256(body).hexdigest())
    return {i.address: i for i in decoder.disasm(body, start)}


def edge(code, pc, mnemonic, dest):
    ins = code[pc]
    check(ins.mnemonic == mnemonic and ins.operands[0].imm == dest, "edge")


def cleanup(data, writer):
    rows = call_sites(data, 0x60e7200)
    row, = [r for r in rows if r[0] <= 0x60e7325 < r[1]]
    start, end, pad, action = row
    check((start, end, action) == (0x60e72eb, 0x60e739d, 0), "cleanup scope")
    calls = [pc for pc, ins in writer.items() if start <= pc < end and ins.mnemonic == "call"]
    check(calls == [start, 0x60e7305, 0x60e7325, 0x60e7343, 0x60e735b, 0x60e7398],
          "protected calls")
    check(writer[pad].mnemonic == "endbr64" and writer[pad+4].op_str == "rbx, rax", "pad")
    jump = writer[pad+7]
    check(jump.mnemonic == "jmp" and jump.operands[0].imm == 0x60e7188, "cold destination")
    print(f"LSDA rows={len(rows)} [{start:x},{end:x}) calls={len(calls)} action={action}",
          f"pad={pad:x} -> {jump.operands[0].imm:x}")


def prove(elf):
    dwarf = elf.get_dwarf_info()
    section = dwarf.eh_frame_sec
    cfi = CallFrameInfo(section.stream, section.size, section.address, dwarf.structs,
                        for_eh_frame=True)
    saved = [16, 15, 14, 13, 12, 6, 3]
    writer = frame(elf, cfi, section, 0x14089b0, 0x60e7200, 0x60e7844, 0x424184,
                   [0x60e7325, 0x60e77f0], 208, saved)
    cold = frame(elf, cfi, section, 0x1408a04, 0x60e716a, 0x60e71f6, 0x4241db,
                 [0x60e7188, 0x60e71a8], 208, saved)
    calls = [0x616be28, 0x616be35, 0x616be43, 0x616be55, 0x616be5d, 0x616be67]
    dispatch = frame(elf, cfi, section, 0x101a14c, 0x616bd60, 0x616beac, None,
                     calls, 48, [16, 12, 6, 3])
    for pc, dest in [(0x60e72eb, 0x6054680), (0x60e7325, 0x616bd60), (0x60e7398, 0x6054680)]:
        edge(writer, pc, "call", dest)
    check(writer[0x60e731e].op_str == "edi, byte ptr [rbx + 0x580]" and
          dispatch[0x616bd76].op_str == "dil, 3", "selector")
    edge(dispatch, 0x616bd7a, "je", calls[0])
    targets = [0x61db130, 0x61db160, 0x61db1d0, 0x61db1d0, 0x61db3e0, 0x61db140]
    for pc, dest in zip(calls, targets):
        edge(dispatch, pc, "call", dest)
    print("60e7325 -> 616bd60 selector=3", " ".join(f"{p:x}->{t:x}" for p,t in zip(calls, targets)))
    for code, pcs in [(writer, [0x60e730a, 0x60e730e, 0x60e7312, 0x60e731e, 0x60e732a, 0x60e7367]),
                      (dispatch, [0x616bd72, 0x616be2d, 0x616be3a, 0x616be3d, 0x616be48, 0x616be4d, 0x616be65]),
                      (cold, [0x60e7188, 0x60e71a5])]:
        for pc in pcs:
            ins = code[pc]
            print(f"{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    data = read_at(elf, 0x424184, 87)
    cleanup(data, writer)
    edge(cold, 0x60e718d, "call", 0x5d50030)
    edge(cold, 0x60e71a8, "call", 0x63f0a50)
    check(call_sites(read_at(elf, 0x4241db, 8), 0x60e716a) ==
          [(0x60e71a8, 0x60e71ad, 0, 0)], "cold LSDA")
    stub = next(decoder.disasm(read_at(elf, 0x63f0a50, 6), 0x63f0a50))
    check(stub.bytes[:2] == bytes.fromhex("ff25"), "PLT jump")
    slot = stub.address + stub.size + stub.disp
    rel = elf.get_section_by_name(".rela.plt")
    item, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    name = elf.get_section(rel["sh_link"]).get_symbol(item["r_info_sym"]).name
    check(item["r_info_type"] == 7 and name == "_Unwind_Resume", "resume relocation")
    print(f"60e718d -> 5d50030; 60e71a8 -> 63f0a50 slot={slot:x} JUMP_SLOT {name} pad=0")
    bad = bytearray(data)
    check(bad[13:15] == bytes.fromhex("f00b"), "pad encoding")
    bad[13] = 0xe4
    other = call_sites(bad, 0x60e7200)[1][2]
    check(other == 0x60e77e4, "control pad")
    edge(writer, other+7, "jmp", 0x60e71b2)
    try:
        cleanup(bad, writer)
    except ValueError as exc:
        check(str(exc) == "cold destination", "unexpected rejection")
        print("control LSDA 424191 f0->e4 pad=60e77e4 -> 60e71b2 rejected:", exc)
    else:
        raise ValueError("accepted wrong cleanup")


def probe():
    digest = sha256((VENDOR / "src/xxhash64.rs").read_bytes()).hexdigest()
    check(digest == "c644234b948126d259d80719013f05632f9edb553ec76fdd1526f1322020cd15", "source")
    check("3 => XxHash64::oneshot(0, tagged) as u32" in
          (DB / "src/block_reader/stored_block.rs").read_text(), "reader")
    print("independent xxhash64.rs sha256=" + digest, flush=True)
    with TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libtwox_hash.rlib"
        exe = Path(tmp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition", "2021"]
        run(rust + ["--crate-name", "twox_hash", "--crate-type", "rlib", "--cfg",
                    'feature="xxhash64"', VENDOR / "src/lib.rs", "-o", lib], check=True)
        run(rust + [HERE / "probe.rs", "--extern", f"twox_hash={lib}", "-o", exe], check=True)
        run([exe], check=True)


if __name__ == "__main__":
    path = Path("artifacts/node/115/hl-node")
    digest = sha256(path.read_bytes()).hexdigest()
    check(digest == TARGET, "node identity")
    print("node115 sha256=" + digest)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    with path.open("rb") as stream:
        binary = ELFFile(stream)
        prove(binary)
    probe()
