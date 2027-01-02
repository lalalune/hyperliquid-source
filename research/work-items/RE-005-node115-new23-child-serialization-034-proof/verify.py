"""Offline #115 limited request result and cleanup binding. Run at repo root."""
from collections import Counter
import subprocess
import csv
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Checks require Python assertions")

target = Path("artifacts/node/115/hl-node")
sha = hashlib.sha256(target.read_bytes()).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha)
stream = target.open("rb")
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian


def read(section, va, n):
    if isinstance(n, bool) or n <= 0:
        raise ValueError("read length must be positive: %r" % (n,))
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - n
    stream.seek(s["sh_offset"] + off)
    return stream.read(n)


timed, limited, request, drop = 0x5860970, 0x4e4a1e0, 0x5aac6a0, 0x57d7770
readers = (0x5821150, 0x5821250, 0x5822490, 0x58225c0, 0x5822700)
wanted = {timed, limited, request, drop, *readers}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        base = int(row["start_va"], 16)
        if base not in wanted:
            continue
        addr = int(row["fde_va"], 16)
        raw = read(".eh_frame", addr, 21)
        length, back, delta, size = struct.unpack_from("<IIiI", raw)
        cie = addr + 4 - back
        header = read(".eh_frame", cie, 25)
        assert length >= 13 and header[4:8] == bytes(4)
        if header[8:14] == b"\x01zPLR\0":
            assert header[17:19] == b"\x07\x9b" and header[23:25] == b"\x1b\x1b"
            assert raw[16] == 4 and length >= 17
            lsda = addr + 17 + struct.unpack_from("<i", raw, 17)[0]
            assert lsda == int(row["lsda_va"], 16)
            if base == timed:
                table = read(".gcc_except_table", lsda, 26)
                print("timed FDE", raw.hex(), "LSDA", hex(lsda), table.hex())
        else:
            assert header[8:17] == b"\x01zR\0\x01x\x10\x01\x1b"
        assert addr + 8 + delta == base and base + size == int(row["end_va"], 16)
        bodies[base] = read(".text", base, size)
        ins = list(md.disasm(bodies[base], base))
        starts = {i.address for i in ins}
        assert sum(i.size for i in ins) == size
        for i in ins:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if base <= dest < base + size:
                    assert dest in starts
        print(f"FDE {addr:x} {base:x}+{size} insns={len(ins)}")
        code[base] = ins
assert code.keys() == wanted
at = {i.address: i for ins in code.values() for i in ins}


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def check(start, expected):
    for line in expected:
        i = at[start]
        assert asm(i) == line, (hex(start), asm(i), line)
        start += i.size


# Recover reader tag sources from immediate writes and actual relative slots.
rela = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if kind == 8}


def callee(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.mem.base == cs.x86.X86_REG_RIP
    return rela[i.address + i.size + op.mem.disp]


def calls(base):
    return [i for i in code[base] if i.mnemonic == "call"]


tags = set()
for base, expected in zip(readers, ([readers[2], *[readers[4]] * 3],
                                    [readers[3], readers[4], readers[4]],
                                    [readers[4]] * 3, [readers[4]] * 2, [])):
    edges = [callee(i) for i in calls(base)]
    assert edges == expected
    writers = [i for i in code[base] if asm(i).startswith("mov byte ptr [rdi], ")]
    tags.update(i.operands[1].imm for i in writers)
    print(f"{base:x} writes", *(f"{i.address:x}={i.operands[1].imm}" for i in writers),
          "calls", *(hex(a) for a in edges))
assert tags == {0, 2, 3, 18}
assert [callee(i) for i in calls(request)] == [readers[0], readers[1], readers[1]]
assert [asm(i) for i in code[request] if asm(i).startswith("mov byte ptr [rbx],")] == [
    "mov byte ptr [rbx], al", "mov byte ptr [rbx], 0x12",
    "mov byte ptr [rbx], 5", "mov byte ptr [rbx], al"]
check(0x5aac6cc, ["cmp eax, 2", "jne 0x5aac762"])
check(0x5aac762, ["mov byte ptr [rbx], 5", "mov dword ptr [rbx + 4], eax"])
tags.add(at[0x5aac762].operands[1].imm)
check(0x4e4a1ee, ["mov rbx, rdi"])
sites = [i.address for i in calls(limited) if callee(i) == request]
assert sites == [0x4e4a2bd, 0x4e4a3c5, 0x4e4a560]
for site in sites:
    error = site + 0x73
    check(site - 10, ["lea rdi, [rsp + 0x10]", "lea rsi, [rsp + 0x30]",
                      "call 0x5aac6a0", "movzx ecx, byte ptr [rsp + 0x10]",
                      "cmp cl, 0x12", f"jne {error:#x}"])
    check(site + 0x43, ["mov byte ptr [rbx], 0x12"])
    for i in code[limited]:
        if error <= i.address < error + 47:
            assert i.mnemonic in ("mov", "movzx") and not i.op_str.startswith(("ecx,", "rcx,", "cl,"))
    check(error + 47, ["mov byte ptr [rbx], cl"])
    print(f"request {site:x} success={site+67:x} error={error+47:x}")

# Compare the existing independent timed build, without writing any operands.
prior = Path("research/work-items/RE-012-node115-timed-decode")
record = next(r for r in json.loads((prior / "records.json").read_text())["records"]
              if r["start"] == timed)
off = record["source_offset"]
built = (prior / "bodies.bin").read_bytes()[off:off + len(bodies[timed])]
assert hashlib.sha256(built).hexdigest() == record["source_body_sha256"]
diff = {k for k, (a, b) in enumerate(zip(built, bodies[timed])) if a != b}
mask = set()
for r in record["relocations"]:
    k = r["offset"]
    assert r["width"] == 4
    mask.update(range(k, k + 4))
    print(f"rel +{k} type={r['kind']} add={r['addend']} {built[k:k+4].hex()} "
          f"{bodies[timed][k:k+4].hex()}")
assert len(mask) == 52 and diff <= mask
print("timed raw differences", len(diff), "outside fields", len(diff - mask))

check(0x58609b2, ["lea rdi, [rsp + 0x48]", "mov rsi, rsp", "mov edx, ebp",
                  "call 0x4e4a1e0", "movups xmm0, xmmword ptr [rsp + 0x48]",
                  "movups xmm1, xmmword ptr [rsp + 0x58]",
                  "movaps xmmword ptr [rsp + 0x10], xmm1",
                  "movaps xmmword ptr [rsp], xmm0"])
check(0x5860a71, ["mov rbx, rax", "mov rdi, rsp", "call 0x57d7770",
                  "mov rdi, rbx", "call 0x63f0a50"])
check(0x5860a08, ["test bpl, bpl", "je 0x5860a17"])
check(0x5860a13, ["test eax, eax", "jne 0x5860a39"])
check(0x5860a6f, ["jmp 0x5860a17"])
check(0x5860a17, ["movaps xmm0, xmmword ptr [rsp]",
                  "movaps xmm1, xmmword ptr [rsp + 0x10]",
                  "movups xmmword ptr [rbx + 0x10], xmm1",
                  "movups xmmword ptr [rbx], xmm0"])
# Verify no explicit snapshot overwrites or stack motion before protected calls.
for i in code[timed]:
    if 0x58609d4 <= i.address < 0x5860a6f and not 0x5860a17 <= i.address < 0x5860a39:
        if i.mnemonic == "call":
            continue
        assert cs.x86.X86_REG_RSP not in i.regs_access()[1]
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                assert op.mem.base == cs.x86.X86_REG_RSP and op.mem.disp >= 32


def parse(data):
    assert data[:4] == b"\xff\x9b\x19\x01"
    end = 5 + data[4]
    assert end == len(data)
    buf = iter(data[5:end])

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            byte = next(buf)
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("oversized ULEB")

    rows = []
    while buf.__length_hint__():
        start, length, pad, action = (uleb() for _ in range(4))
        assert start >= (rows[-1][1] if rows else 0)
        assert timed + start in at and (not pad or timed + pad in at)
        rows.append((start, start + length, pad, action))
    assert rows[-1][1] == len(bodies[timed])
    return rows


def bind(data):
    rows = parse(data)
    links = []
    for i in calls(timed):
        pc = i.address + i.size - 1 - timed
        matches = [(pad, action) for a, b, pad, action in rows if a <= pc < b]
        assert len(matches) == 1
        links.append((i.address, callee(i), *matches[0]))
    assert links == [
        (0x5860994, 0x5c842e0, 0, 0), (0x58609bc, limited, 0, 0),
        (0x58609d9, 0x5c842e0, 257, 0), (0x5860a03, 0x5c84210, 257, 0),
        (0x5860a69, 0x5c87d50, 257, 0), (0x5860a77, drop, 276, 1),
        (0x5860a7f, 0x63f0a50, 0, 0), (0x5860a84, 0x1680cab, 0, 0)]
    return rows, links


rows, links = bind(table)
assert rows[1][1] == 255 and rows[2][0] == 260
check(timed + 255, ["jmp 0x5860a17", "mov rbx, rax"])
print("LSDA relative start/end/pad/action", rows)
for site, dest, pad, action in links:
    print(f"{site:x}->{dest:x} landing={timed+pad if pad else 0:x} action={action}")

# Both mutations retain legal instruction boundaries. Change the pad to the
# next instruction, then independently change the cleanup action index.
for pos, value in [(12, 0x84), (14, 1)]:
    bad = bytearray(table)
    bad[pos] = value
    assert parse(bad) != rows
    try:
        bind(bad)
    except AssertionError:
        print(f"rejected LSDA+{pos} {table[pos]:02x}->{value:02x}")
    else:
        raise AssertionError("corrupt LSDA accepted")

check(drop, ["movzx eax, byte ptr [rdi]", "cmp eax, 0x12", "je 0x57d777d",
             "cmp eax, 0xf", "jae 0x57d777e", "ret", "je 0x57d779a",
             "cmp eax, 0x10", "je 0x57d777d", "mov rsi, qword ptr [rdi + 8]"])
for tag in sorted(tags | {15, 17}):
    pc = drop + 3
    path = []
    while pc < 0x57d7785:
        i = at[pc]
        path.append(f"{pc:x}")
        if i.mnemonic == "ret":
            break
        pc += i.size
        if i.mnemonic == "cmp":
            rhs = i.operands[1].imm
        elif (i.mnemonic == "je" and tag == rhs) or (i.mnemonic == "jae" and tag >= rhs):
            pc = i.operands[0].imm
    assert (pc == 0x57d777d) == (tag in tags)
    print(f"tag={tag}", *path, "exit", hex(pc))

# The child test checks these exact labels and physical counts against its API.
crate = Path("src/node115-gossip-rpc-request/limited")
results = subprocess.run(
    ["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked",
     "--manifest-path", str(crate / "Cargo.toml"), "--all-targets"],
    stdout=subprocess.PIPE, text=True, check=True)
for name in ("fresh_limited_rows_from_frozen_request_relation",
             "physical_count_and_logical_limit_are_independent"):
    assert f"test {name} ... ok" in results.stdout
    print("PASS", name)
counts = Counter()
for line in (crate.parent / "cases.tsv").read_text().splitlines():
    fields = line.split("\t")
    if fields[:2] == ["1", "0"]:
        label = fields[4].split("|")[0].split(":")[0]
        counts[18 if label in {"v0", "v1", "v2"} else int(label.removeprefix("e"))] += 1
assert set(counts) == tags and sum(counts.values()) == 190
print("limited cases per raw tag", sorted(counts.items()))
