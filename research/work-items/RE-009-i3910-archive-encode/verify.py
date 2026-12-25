#!/usr/bin/env python3
"""Re-read the selected EvmBlocks writer and its nested MessagePack paths on #115."""
from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path("tools").resolve()))
from elf_index import unwind_index

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
raw = Path("artifacts/node/115/hl-node").read_bytes()
if sha256(raw).hexdigest() != SHA:
    raise SystemExit("requires the pinned #115 node")
sections, rows = unwind_index(raw)
sec = {s["name"]: s for s in sections}
fdes = {r["start"]: r["fde"] for r in rows if r["section"] == ".text"}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
records = {"sha256": SHA, "fdes": {}, "fields": {}, "edges": {}, "switches": {}, "sites": {}}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def read(name, addr, size):
    s = sec[name]
    delta = addr - s["address"]
    require(0 <= delta <= s["size"] - size, (name, hex(addr), size))
    index = s["offset"] + delta
    return raw[index:index + size]


rela = sec[".rela.dyn"]
slots = {p: v for p, k, v in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if k == 8}


@cache
def instructions(start):
    ptr = fdes[start]
    length, _, delta, size = struct.unpack("<IIiI", read(".eh_frame", ptr, 16))
    require(length >= 12 and ptr + 8 + delta == start and size > 0, hex(start))
    fde = read(".eh_frame", ptr, length + 4)
    code = read(".text", start, size)
    result = list(md.disasm(code, start))
    require(sum(i.size for i in result) == size, ("decode", hex(start)))
    records["fdes"][hex(start)] = [
        hex(start + size), hex(ptr), sha256(fde).hexdigest(), sha256(code).hexdigest(),
    ]
    return result


def ref(i):
    for op in i.operands:
        if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def site(fn, pc, expected):
    i = next(t for t in instructions(fn) if t.address == pc)
    got = f"{i.mnemonic} {i.op_str}"
    require(got == expected, (hex(pc), expected, got))
    records["sites"][hex(pc)] = [hex(fn), i.bytes.hex(), got]


def edges(fn, *expected):
    # Include jumps to shared helper tails and indirect calls via RELATIVE slots.
    dests = []
    for i in instructions(fn):
        if i.mnemonic != "call" and not i.mnemonic.startswith("j"):
            continue
        op = i.operands[0]
        slot = ref(i)
        target = op.imm if op.type == cs.x86.X86_OP_IMM else slots.get(slot)
        if target in expected:
            row = [hex(i.address), i.mnemonic, hex(target)]
            if slot is not None:
                row.append(hex(slot))
            dests.append(row)
    require(set(expected) == {int(x[2], 16) for x in dests}, (hex(fn), expected, dests))
    records["edges"][hex(fn)] = dests


def labels(fn, words):
    # Follow the literal pointer and its actual length. Shared receipt cases
    # converge on the same mov edx,7. Ignore type names at newtype wrappers.
    seq = instructions(fn)
    found = []
    pos = 0
    for word in words.split():
        for j in range(pos, len(seq)):
            ptr = ref(seq[j])
            if seq[j].mnemonic != "lea" or ptr is None:
                continue
            if not sec[".rodata"]["address"] <= ptr < sec[".rodata"]["address"] + sec[".rodata"]["size"]:
                continue
            if read(".rodata", ptr, len(word)) != word.encode():
                continue
            reg = "ecx" if seq[j].reg_name(seq[j].operands[0].reg) == "rdx" else "edx"
            moves = [t for t in seq[j + 1:j + 10] if t.mnemonic == "mov"
                     and t.reg_name(t.operands[0].reg) == reg
                     and t.operands[1].type == cs.x86.X86_OP_IMM]
            require(moves and moves[0].operands[1].imm == len(word), (hex(seq[j].address), word))
            found.append([hex(seq[j].address), hex(ptr), hex(moves[0].address), word])
            pos = j + 1
            break
        else:
            raise ValueError((hex(fn), word))
    records["fields"][hex(fn)] = found


def switch(fn, table, names=None):
    ins = instructions(fn)
    j = next(k for k, i in enumerate(ins) if ref(i) == table)
    require([i.mnemonic for i in ins[j:j + 4]] == ["lea", "movsxd", "add", "jmp"], hex(fn))
    cases = []
    for k in range(len(names) if names else 7):
        dst = table + struct.unpack("<i", read(".rodata", table + k * 4, 4))[0]
        require(any(i.address == dst for i in ins), hex(dst))
        case = [hex(dst)]
        if names:
            literal = next(row for row in records["fields"][hex(fn)] if int(row[0], 16) >= dst)
            require(literal[3] == names[k], (hex(dst), literal))
            case.append(names[k])
        cases.append(case)
    records["switches"][hex(table)] = [hex(fn), hex(ins[j].address), cases]
    return cases


# Named binary selection for DbKind 23. The other call uses array mode.
edges(0x5b57860, 0x5828a30)
edges(0x5828a30, 0x5af60d0)
for pc, op in [
    (0x5828bf6, "movzx eax, byte ptr [r15 + 0x40]"),
    (0x5828bfb, "cmp eax, 0x17"),
    (0x5828c03, "jae 0x5828ccd"),
    (0x5828c31, "mov dword ptr [rsp + 0x88], 0x400"),
    (0x5828c54, "call 0x5af60d0"),
    (0x5828ccd, "mov ecx, 0x1c800000"),
    (0x5828cd2, "bt ecx, eax"),
    (0x5828cd5, "jae 0x5828c09"),
    (0x5828d03, "mov dword ptr [rsp + 0x88], 0x1000400"),
    (0x5828d0e, "mov byte ptr [rsp + 0x8c], 0"),
    (0x5828d1b, "lea rdx, [rsp + 0x80]"),
    (0x5828d26, "call 0x5af60d0"),
]:
    site(0x5828a30, pc, op)
site(0x5af60d0, 0x5af60f0, "cmp byte ptr [rdx + 0xb], 0")
site(0x5af60d0, 0x5af60fe, "mov edx, 5")
site(0x57ce100, 0x57ce11f, "mov ebp, 0x80")
site(0x57ceba0, 0x57cebbf, "mov ebp, 0x90")
site(0x52f0080, 0x52f00b4, "mov byte ptr [rcx + rsi], 0xc0")
labels(0x5af60d0, "block receipts system_txs read_precompile_calls highest_precompile_address")
edges(0x5af60d0, 0x57ce100, 0x57ceba0, 0x57cf860, 0x5af7a60, 0x52d95a0,
      0x527d2d0, 0x4daa4e0, 0x4e2e850, 0x52f0080)
labels(0x5af7a60, "Reth115")
edges(0x5af7a60, 0x5ba73c0, 0x176b890, 0x57ce100, 0x57cf860, 0x5b60fa0)
# An already-initialized cell supplies both halves of the hash. Otherwise
# the conversion initializes the cell before entering the same copy path.
edges(0x176b890, 0x176eca0, 0x1768fe0)
for pc, op in [
    (0x176b8a4, "mov rax, qword ptr [rsi + 0x300]"),
    (0x176b8ab, "cmp rax, 2"), (0x176b8af, "jne 0x176b9e2"),
    (0x176b8b5, "movups xmm0, xmmword ptr [r15 + 0x309]"),
    (0x176b8bd, "movups xmm1, xmmword ptr [r15 + 0x319]"),
    (0x176b8c5, "movups xmmword ptr [rsp + 0x398], xmm1"),
    (0x176b8cd, "movups xmmword ptr [rsp + 0x388], xmm0"),
    (0x176b981, "lea rsi, [rsp + 0x88]"), (0x176b989, "mov edx, 0x320"),
    (0x176b9f1, "jmp 0x176b8b5"),
]:
    site(0x176b890, pc, op)
site(0x5b60fa0, 0x5b6109f, "lea rsi, [r14 + 0x300]")
labels(0x5b60fa0, "header hash header body transactions ommers withdrawals")
edges(0x5b60fa0, 0x4e2f1f0, 0x5ae0e20, 0x529c420, 0x5274900, 0x52fa560, 0x52f0080)
edges(0x5274900, 0x5ae0e20)
edges(0x52fa560, 0x5abb550)
labels(0x5abb550, "index validatorIndex address amount")
edges(0x5abb550, 0x4fb2d10, 0x4e2e850)

# The header also calls out-of-line named field helpers.
labels(0x5ae0e20, "parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot "
       "difficulty extraData mixHash withdrawalsRoot parentBeaconBlockRoot requestsHash blockAccessListHash")
header = {
    0x5b6a1f0: ("logsBloom", 0x4e2e710), 0x5b6a180: ("number", 0x4fb2d10),
    0x5b68360: ("gasLimit", 0x4fb2d10), 0x5b6c7e0: ("gasUsed", 0x4fb2d10),
    0x5b68bf0: ("timestamp", 0x4fb2d10), 0x5b6a530: ("nonce", 0x4e2db40),
    0x5b6b690: ("baseFeePerGas", 0x4efffd0), 0x5b6bed0: ("blobGasUsed", 0x4efffd0),
    0x5b697e0: ("excessBlobGas", 0x4efffd0), 0x5b6c780: ("slotNumber", 0x4efffd0),
}
edges(0x5ae0e20, *header, 0x4e2f1f0, 0x4e2e850, 0x5b6b6f0, 0x5b694f0, 0x5b68c60, 0x5b6c640)
for helper, (name, target) in header.items():
    labels(helper, name)
    edges(helper, target)
edges(0x5b6b6f0, 0x4e2f1f0)
edges(0x5b6c640, 0x4e2f1f0)
site(0x5ae0e20, 0x5ae0e49, "sbb eax, 0")
site(0x5ae0e20, 0x5ae0e73, "add edx, 0x10")

# The signed transaction's last field and raw system transactions share the enum.
edges(0x529c420, 0x5b63fb0)
labels(0x5b63fb0, "signature transaction")
edges(0x5b63fb0, 0x4f014f0, 0x5b6c070)
site(0x4f014f0, 0x4f014ff, "cmp byte ptr [rdx + 0xa], 0")
site(0x4f014f0, 0x4f015b2, "mov edx, 3")
edges(0x4f014f0, 0x57ceba0, 0x5323a10, 0x53222d0)
edges(0x5323a10, 0x4fb3080)
edges(0x53222d0, 0x4fb2d10)
tags = ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"]
tx = [0x5b5ea70, 0x5b5faa0, 0x5b5f410, 0x5b60150, 0x5b60c30]
labels(0x5b6c070, "Legacy Eip7702 Eip1559 Eip4844 Eip2930")
edges(0x5b6c070, *tx)
cases = switch(0x5b6c070, 0x93e28c, tags)
for (start, tag), writer in zip(cases, tx):
    tail = next(e for e in records["edges"]["0x5b6c070"] if int(e[0], 16) >= int(start, 16))
    require(tail[1:] == ["jmp", hex(writer)], (tag, tail))
for idx, fn in enumerate(tx):
    keys = ("chainId nonce gasPrice gas to value input" if idx < 2 else
            "chainId nonce gas maxFeePerGas maxPriorityFeePerGas value input")
    labels(fn, keys)
    extra = [
        [0x4efffd0, 0x4e2e850, 0x52f0080],
        [0x4e2e850, 0x52f0080, 0x5b6b8c0],
        [0x5b6bf30, 0x5b6b8c0],
        [0x5b6a2b0, 0x5b6b8c0, 0x5b6c850, 0x5b68240],
        [0x5b6a2b0, 0x5b6b8c0, 0x5b69490],
    ][idx]
    edges(fn, *extra, 0x4fb2d10, 0x4f00770, 0x5b694f0, 0x5b68c60)
for pc, op in [(0x5b5ea8e, "cmp qword ptr [rsi], 1"), (0x5b5ea92, "mov edx, 7"),
               (0x5b5ea97, "sbb edx, 0"), (0x5b5eaee, "je 0x5b5eb30")]:
    site(0x5b5ea70, pc, op)
for fn, key, target in [
    (0x5b6bf30, "to", 0x4e2e850), (0x5b6a2b0, "to", 0x4e2e850),
    (0x5b6b8c0, "accessList", 0x52f35b0), (0x5b6c850, "blobVersionedHashes", 0x52b48e0),
    (0x5b68240, "maxFeePerBlobGas", 0x4f00770), (0x5b69490, "authorizationList", 0x52818e0),
]:
    labels(fn, key)
    edges(fn, target)
site(0x5b6bf30, 0x5b6bfac, "mov byte ptr [rax + rsi], 0xc0")
edges(0x52f35b0, 0x5adf0b0)
labels(0x5adf0b0, "address storageKeys")
edges(0x5adf0b0, 0x4e2e850, 0x52b48e0)
edges(0x52b48e0, 0x4e2f1f0)
edges(0x52818e0, 0x5b64580)
labels(0x5b64580, "chainId address nonce yParity r s")
edges(0x5b64580, 0x4fb3080, 0x4e2e850, 0x4fb2d10, 0x57d00b0, 0x5b694f0)
site(0x5b64580, 0x5b645af, "mov edx, 6")
site(0x5b64580, 0x5b646c6, "movzx r12d, byte ptr [r14 + 0x7c]")
site(0x5b64580, 0x5b646f8, "mov rdx, r12")
site(0x5b64580, 0x5b646fb, "call 0x57d00b0")
site(0x57d00b0, 0x57d00be, "cmp rdx, 0x100")
site(0x57d00b0, 0x57d00c7, "test dl, dl")
site(0x57d00b0, 0x57d00c9, "js 0x57d015d")
site(0x57d00b0, 0x57d00ef, "mov byte ptr [rax + rsi], dl")
site(0x57d00b0, 0x57d0165, "call 0x57d0250")
site(0x57d0250, 0x57d027a, "mov byte ptr [rcx + rax], 0xcc")

# Confirm parity independently on the archive Eip7702 read path.
edges(0x1bf4160, 0x1a49c60, 0x18bd890)
edges(0x18bd890, 0x1a49c60)
edges(0x1a49c60, 0x2675b20)
edges(0x2675b20, 0x1a7f5d0)
edges(0x1a7f5d0, 0x180dd00, 0x14bae70)
require(switch(0x1a7f5d0, 0x540044)[3] == ["0x1a7f999"], "yParity dispatch")
site(0x180dd00, 0x180dd2d, "cmp eax, 0x79")
site(0x180dd00, 0x180dd68, "mov al, 3")
for n, ch in enumerate(b"Parity", 1):
    site(0x180dd00, 0x180dd36 + (n - 1) * 10 + (2 if n == 6 else 0),
         f"cmp byte ptr [rsi + {n}], {ch:#x}")
site(0x14bae70, 0x14baf11, "cmp edx, 0x100")
site(0x14bae70, 0x14baf47, "cmp edx, 0xff")

# Receipt Log stores LogData under data when the writer is binary.
edges(0x52d95a0, 0x5b5dfe0)
labels(0x5b5dfe0, "tx_type Legacy Eip7702 Eip1559 Eip4844 Eip2930 success cumulative_gas_used logs")
switch(0x5b5dfe0, 0x93e1d4, tags)
edges(0x5b5dfe0, 0x57cf860, 0x57d0b20, 0x57d00b0, 0x52da7f0)
site(0x52da7f0, 0x52da994, "cmp byte ptr [r14 + 0xa], 0")
edges(0x52da7f0, 0x50b4430)
labels(0x50b4430, "address data")
edges(0x50b4430, 0x4e2e850, 0x5ae4880)
labels(0x5ae4880, "topics data")
edges(0x5ae4880, 0x52b48e0, 0x5b68c60)
edges(0x527d2d0, 0x5af6860)
labels(0x5af6860, "tx receipt from")
edges(0x5af6860, 0x5b6c070, 0x5b5dfe0, 0x4e2e850)
for pc in (0x5af6951, 0x5af6a1a):
    site(0x5af6860, pc, "mov byte ptr [rax + rsi], 0xc0")

# Nested L1Map pair collectors, including the buffered tuple path.
site(0x4daa4e0, 0x4daa4ee, "neg rcx")
site(0x4daa4e0, 0x4daa4f1, "jno 0x4daa518")
site(0x4daa4e0, 0x4daa553, "imul r8, rcx, 0x38")
edges(0x4daa4e0, 0x527d660)
edges(0x527d660, 0x57ceba0, 0x531faa0, 0x52dc0e0, 0x527f000)
edges(0x531faa0, 0x4e2e850)
edges(0x52dc0e0, 0x5313860)
edges(0x5313860, 0x5af53e0, 0x5af5570)
edges(0x527f000, 0x57ceba0, 0x5313860, 0x5af52c0, 0x5af5ee0)
site(0x527d660, 0x527d913, "mov byte ptr [rax + rsi], 0x92")
site(0x527d660, 0x527da89, "mov byte ptr [rcx + rax], 0x92")
site(0x527f000, 0x527f2e2, "mov byte ptr [rax + rsi], 0x92")
site(0x5313860, 0x53138c0, "mov byte ptr [rcx + rax], 0x92")
labels(0x5af52c0, "input gas_limit")
edges(0x5af52c0, 0x5b68c60, 0x57d00b0)
labels(0x5af5ee0, "Ok Error UnexpectedError OutOfGas gas_used bytes")
switch(0x5af5ee0, 0x93d280, ["Ok", "OutOfGas", "Error", "UnexpectedError"])
edges(0x5af5ee0, 0x57ce100, 0x57cf860, 0x57d00b0, 0x52712c0)
site(0x5af5ee0, 0x5af5f19, "mov edx, 1")
site(0x5af5ee0, 0x5af5f63, "mov edx, 2")

# Fixed binary widths and byte-order transforms on the nonhuman writer.
edges(0x52712c0, 0x57cf4b0)
edges(0x5b68c60, 0x57cf4b0)
edges(0x5b694f0, 0x4fb3080)
edges(0x4fb3080, 0x4fb1a20, 0x57cf4b0)
edges(0x4efffd0, 0x4fb2d10)
site(0x4fb1a20, 0x4fb1ac6, "mov qword ptr [rbx + 0x10], 0x20")
site(0x4fb1a20, 0x4fb1a63, "pshuflw xmm3, xmm3, 0x1b")
site(0x4fb2d10, 0x4fb2da5, "bswap r12")
site(0x4f00770, 0x4f0083e, "pshuflw xmm2, xmm2, 0x1b")
for fn, pc, width in [
    (0x4fb2d10, 0x4fb2dab, "8"), (0x4e2db40, 0x4e2dc7a, "8"),
    (0x4f00770, 0x4f00863, "0x10"), (0x4e2e850, 0x4e2eae8, "0x14"),
    (0x4e2f1f0, 0x4e2f2a7, "0x20"), (0x4e2e710, 0x4e2e7db, "0x100"),
]:
    site(fn, pc, f"mov edx, {width}")
    edges(fn, 0x57cf4b0)

# One compact JSON row per function in each category.
output = ["{", f'  "sha256": "{SHA}",']
groups = ("fdes", "fields", "edges", "switches", "sites")
for group in groups:
    output.append(f'  "{group}": {{')
    entries = records[group]
    output.append(",\n".join(f'    "{key}": {json.dumps(entries[key])}'
                             for key in sorted(entries, key=lambda x: int(x, 16))))
    output.append("  }" + ("," if group != groups[-1] else ""))
encoded = ("\n".join(output + ["}"]) + "\n").encode()
require(json.loads(encoded) == records, "records encoding")
path = HERE / "records.json"
if sys.argv[1:] == ["--write"]:
    path.write_bytes(encoded)
elif len(sys.argv) != 1:
    raise SystemExit("use verify.py [--write] from the repository root")
else:
    require(path.read_bytes() == encoded, "records mismatch")
print(f"#115 {SHA}, Capstone {cs.__version__}")
print(f"{len(records['fdes'])} FDE extents, {sum(map(len, records['fields'].values()))} labels, "
      f"{sum(map(len, records['edges'].values()))} selected transfers, "
      f"{len(records['switches'])} switches, {len(records['sites'])} instruction checks")
print(f"{sha256(encoded).hexdigest()}  records.json")
