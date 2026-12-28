"""Static #115 block projection and JSON key comparison. No target execution."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

if not __debug__:
    raise SystemExit("assertions required")
sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import parse_cie

def sha(b):
    return hashlib.sha256(b).hexdigest()


w = Path("work/i11361-pair-b")
binpath = Path("artifacts/node/115/hl-node")
data = binpath.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest
print("RE-012-node115-i11361-pair-b", digest, "Capstone", cs.__version__)
sec = {s["name"]: s for s in sections(data)}
for name in (".rodata", ".eh_frame", ".eh_frame_hdr"):
    assert sec[name]["offset"] == sec[name]["address"]
t = sec[".text"]
bias = t["address"] - t["offset"]
assert bias == 4096
raw = [f"node115 {digest} ELF-VA x86-64 Intel text-bias={bias:#x}"]


def section(name):
    s = sec[name]
    return data[s["offset"]:s["offset"] + s["size"]]


def literal(va, n):
    r = sec[".rodata"]
    assert r["address"] <= va <= r["address"] + r["size"] - n
    word = data[va:va+n]
    raw.append(f"DATA {va:x} {word.hex()} {word!r}")
    return word.decode()


# Resolve the selected .eh_frame_hdr rows to actual PC-relative FDEs and CIEs.
block, header, entry, array = 0x299e250, 0x22db990, 0x25ac080, 0x25383b0
wanted = {block, header, entry, array, 0x25bf160, 0x25a4460, 0x1720370, 0x2a05f60,
          0x2d02b00, 0x2dd5580, 0x2d058b0, 0x2a24880, 0x2a0b330, 0x22d0ca0, 0x260aba0}
h = sec[".eh_frame_hdr"]["address"]
assert data[h:h+4] == bytes.fromhex("011b033b")
frame = sec[".eh_frame"]["address"]
assert h + 4 + struct.unpack_from("<i", data, h+4)[0] == frame
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, spans = {}, {}
for rel, ptr in struct.iter_unpack("<ii", section(".eh_frame_hdr")[12:]):
    start, fde = h + rel, h + ptr
    if start not in wanted:
        continue
    n, delta, pc, size = struct.unpack_from("<IIii", data, fde)
    cie = fde + 4 - delta
    length, zero = struct.unpack_from("<II", data, cie)
    assert frame <= cie < fde < fde+4+n <= frame + sec[".eh_frame"]["size"] and not zero
    assert parse_cie(data, cie, cie+8, cie+4+length, frame, frame)["fde_encoding"] == 0x1b
    end = start + size
    assert start not in spans and fde+8+pc == start and t["address"] <= start < end <= t["address"]+t["size"]
    body = data[start-bias:end-bias]
    spans[start] = (end, sha(body))
    raw.append(f"FDE {fde:x} CIE {cie:x} {start:x}..{end:x} {sha(body)}")
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)
assert set(spans) == wanted

# Only the relevant registry shards, one at a time. No catalogue load.
reg = Path("research/byte-windows.json")
index = json.loads(reg.read_bytes())
assert index["targets"]["node115"]["sha256"] == digest
found = set()
for name in ("", "dep-jsonrpsee-response", "evm-rpc-server-macro", "harness-units",
             "residual-unit-sweep", "dep-vendored-crates-06", "fp-evm-rpc", "dep-vendored-crates-01"):
    f = reg.with_suffix("") / (name+".json")
    assert not name or str(f) in index["shards"]
    for row in (json.loads(f.read_bytes()) if name else index)["windows"]:
        va = row["start"]
        if va in wanted:
            assert row["target"] == "node115" and va not in found
            assert spans[va] == (row["end"], row["target_body_sha256"])
            found.add(va)
            raw.append(f"REG {va:x} {row['id']}")
assert wanted - found == {0x1720370}
print("FDEs", len(spans), "registry extent+hash", len(found), "projector checked separately")

slots = {0x64508c0: 0x2dd5580, 0x6450b80: 0x2d058b0, 0x6445688: 0x2a24880,
         0x64e2258: 0x1720370, 0x64e13d8: 0x946dcc}
seen = {}
for at, kind, value in struct.iter_unpack("<QQq", section(".rela.dyn")):
    if at in slots or at == 0x64df508:
        raw.append(f"RELA {at:x} {kind:x} {value:x}")
        if at in slots:
            assert kind == 8
            seen[at] = value
        else:
            assert kind == (7 << 32 | 6)
            pos = struct.unpack_from("<I", section(".dynsym"), 7*24)[0]
            assert section(".dynstr")[pos:pos+7] == b"memcpy\0"
            seen[at] = "memcpy"
assert seen == slots | {0x64df508: "memcpy"}


def rip(i):
    op = i.operands[-1].mem
    assert op.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.disp


def check(pc, expected):
    i = code[pc]
    assert i.mnemonic + " " + i.op_str == expected, (hex(pc), i.mnemonic, i.op_str)


check(0x2a06134, "mov ecx, 0x14")
assert literal(rip(code[0x2a06125]), 20) == "eth_getBlockByNumber"
for site, target in [(0x2a06139, 0x2d02b00), (0x2a24ac8, 0x2a0b330), (0x2a0b3fa, 0x2a0bf50),
                     (0x2d05ec0, 0x22d0ca0), (0x22d0e31, 0x260aba0), (0x260ad6d, block),
                     (0x299e2ba, header), (0x299e332, entry), (0x299e35f, 0x25a4460)]:
    check(site, f"call {target:#x}")
assert [rip(code[x])+24 for x in (0x2d02b68, 0x2dd560c, 0x2d05c0c)] == list(slots)[:3]
check(0x2d05c25, "call qword ptr [rax + 0x18]")
assert rip(code[0x2a0b784]) == 0x64e2258
check(0x2a0b784, "call qword ptr [rip + 0x3ad6ace]")
assert all(rip(code[pc]) == 0x64df508 for pc in
           (0x2a0b5c6, 0x2a0b7f7, 0x2a0b80d, 0x17203a4, 0x17206ba, 0x1720ed6, 0x1721047))
check(0x1721195, "jmp 0x17203bc")
check(0x1720c85, "mov qword ptr [rsp + 0xd0], 1")
check(0x1720c94, "jmp 0x1720ebc")
check(0x1720ead, "mov qword ptr [rsp + 0xd0], 0")
check(0x172104e, "mov edx, 0x370")
check(0x1721059, "mov edx, 0x390")
check(0x1721056, "call r15")
check(0x1721069, "call r15")
check(0x17206d7, "mov rax, qword ptr [rsp + 0x8d0]")
check(0x17206df, "mov qword ptr [rsp + 0x70], rax")
check(0x1720f3c, "mov rbx, qword ptr [rsp + 0x70]")
check(0x1720f7a, "je 0x1720faa")
check(0x1720fc5, "je 0x1721017")
check(0x1720f1c, "mov qword ptr [rsp + 0x500], 0")
check(0x1720f28, "mov qword ptr [rsp + 0x528], 1")
check(0x1721081, "mov qword ptr [r12 + 0x3a0], rbx")
check(0x299e2f0, "cmp qword ptr [rbx + 0x328], 0")
check(0x299e340, "cmp dword ptr [rbx + 0x370], 2")
check(0x25a44f6, "jmp 0x25383b0")
check(0x25a450e, "jmp 0x255bc60")
check(0x260ad4a, "jne 0x260ad67")
assert literal(rip(code[0x260ad4c]), 4) == "null"

# Follow only the successful edges in the two field writers. Other header
# options absent, base fee present or absent, transactions tag 0 or 1.
def fields(start, stop, fee, read=literal):
    # Other optional header keys and withdrawals are absent.
    skip = {0x299e376, 0x22dbc1b, 0x22dbc42, 0x22dbc75,
            0x22dbcaa, 0x22dbcd3, 0x22dbcfc, 0x22dbd23}
    # Match projector stores relative to the first copy source to writer tests.
    for store, guard in [(0x1720f1c, 0x299e2cc), (0x1720f28, 0x299e2f8)]:
        dst, val = code[store].operands
        assert dst.mem.disp - code[0x172103f].operands[1].mem.disp == code[guard-8].operands[0].mem.disp
        if val.imm == 0:
            skip.add(guard)
    if not fee:
        skip.add(0x22dbbe6)
    out, addr, n = [], None, None
    pc = start
    while pc != stop:
        i = code[pc]
        pc += i.size
        if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"):
            addr = rip(i)
        if i.mnemonic == "mov" and i.op_str.startswith("edx, "):
            n = i.operands[1].imm
        if i.mnemonic == "call":
            if i.address == 0x299e2ba:
                out.extend(fields(header, 0x22dbd4e, fee, read))
            elif i.address != 0x299e26c:
                out.append(read(addr, n))
            addr = n = None
        if i.group(cs.CS_GRP_JUMP):
            if prev.mnemonic == "test" and prev.op_str == "rax, rax":
                assert i.mnemonic in ("je", "jne")
                take = i.mnemonic == "je"
            else:
                assert prev.mnemonic == "cmp" and i.mnemonic in ("je", "jne", "jo")
                take = i.address in skip
            if take:
                pc = i.operands[0].imm
                assert i.address < pc <= stop
        prev = i
    return out


def keys(fee, read=literal):
    return fields(block, 0x299e39f, fee, read)


# Map key -> quoted string -> colon -> zero-length vector.
check(0x299e31c, "lea rcx, [rbx + 0x390]")
check(0x25ac0cf, "call 0x25bf160")
check(0x25ac101, "jmp 0x25383b0")
check(0x25383bf, "mov r12, qword ptr [rsi + 0x10]")
check(0x25383dd, "test r12, r12")
check(0x25383e0, "je 0x2538444")
assert rip(code[0x25bf191]) == 0x64e13d8
for c in sorted(set(b"uncles")):
    assert literal(slots[0x64e13d8]+c, 1) == "\0"
check(0x25ac092, "mov rbx, rcx")
check(0x25ac0f5, "mov rsi, rbx")
check(0x1720faa, "mov ebp, 1")
check(0x1721079, "mov qword ptr [r12 + 0x398], rbp")


def empty_path():
    # For zero input length the pointer is 1 and the length is 0.
    vec = code[0x299e31c].operands[1].mem.disp
    words = {code[0x1721079].operands[0].mem.disp: code[0x1720faa].operands[1].imm,
             code[0x1721081].operands[0].mem.disp: 0}
    zero = words[vec + code[0x25383bf].operands[1].mem.disp] == 0
    branch = code[0x25383e0]
    return (zero == (branch.mnemonic == "je")) and branch.operands[0].imm == 0x2538444


assert empty_path()
for pc in (0x25bf183, 0x25bf25a, 0x25bf273, 0x25ac0e8, 0x25383cf, 0x2538453):
    check(pc, "call 0x22f2f70")
quote, close, colon, left, right = (literal(rip(code[pc]), 1) for pc in
                                    (0x25bf177, 0x25bf264, 0x25ac0d9, 0x25383c3, 0x2538444))
fragment = quote + literal(rip(code[0x299e323]), 6) + close + colon + left + right
assert fragment == '"uncles":[]'
required = keys(False)
present = keys(True)
assert required == [k for k in present if k != "baseFeePerGas"]
assert present[-3:] == ["size", "uncles", "transactions"]
assert len(set(required)) == len(required) == 19 and len(present) == 20
print("empty vector", fragment)
print("fee present", *present)

# Preserve raw selected instructions including the skipped branches.
ranges = """
2a06125:2a0613e 2d02b68:2d02b6f 2dd560c:2dd5613 2d05bc2:2d05bcb 2d05c0c:2d05c28
2a24a92:2a24acd 2a0b376:2a0b383 2a0b3fa:2a0b3ff 2a0b59a:2a0b5cc 2a0b76d:2a0b794 2a0b7e2:2a0b813
1720390:17203bc 1721180:172119a 17206a5:172071d 1720c85:1720c99 1720ead:1720f5c 1720f6e:1720f7c
1720faa:17210b3 2d05ea4:2d05ec5 22d0e2b:22d0e36 260ad46:260ad72
299e250:299e39f 22db990:22dbd58 25ac080:25ac106 25bf16e:25bf1bb 25bf247:25bf278
25383b0:253845f 25a44d6:25a4513
"""
for span in ranges.split():
    pc, end = (int(x, 16) for x in span.split(":"))
    while pc < end:
        i = code[pc]
        raw.append(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        pc += i.size
    assert pc == end
(w/"target.txt").write_text("\n".join(dict.fromkeys(raw))+"\n", encoding="utf-8")

# Compare top-level keys separately from order. Never infer matching values
# from matching names. Keep the empty array distinct from null and omission.
def missing(obj, expected):
    return [k for k in expected if k not in obj]


source_order = "number hash parentHash timestamp gasLimit gasUsed baseFeePerGas transactions".split()
gap = "sha3Uncles miner stateRoot transactionsRoot receiptsRoot logsBloom difficulty extraData mixHash nonce size uncles".split()
assert missing(dict.fromkeys(source_order), required) == gap
assert [k for k in present if k in source_order] == [
    "hash", "parentHash", "number", "gasLimit", "gasUsed", "timestamp", "baseFeePerGas", "transactions"]
responses = {}
for line in (w/"payloads.tsv").read_text(encoding="utf-8").splitlines():
    text, full, payload = line.split("\t")
    value = json.loads(payload)
    assert (text, full) not in responses
    responses[text, full] = payload
    if text == "pending":
        assert payload == "null"
        continue
    assert list(value) == source_order and missing(value, present) == gap
    assert missing(value, required) == gap and fragment not in payload
    h = 0 if text == "0x0" else 25
    assert value["number"] == hex(h) and value["baseFeePerGas"] == hex(360000000 if h else 0)
    txs = value["transactions"]
    if h:
        assert len(txs) == 1
        tx_hash = txs[0]["hash"] if full == "true" else txs[0]
        assert tx_hash == "0x" + "19"*32
    else:
        assert not txs
    print("MISMATCH", text, full, "missing", len(gap), "of", len(present))
assert set(responses) == {(t, b) for t in ("0x0", "0x19", "latest", "pending") for b in ("false", "true")}
assert all(responses["0x19", b] == responses["latest", b] for b in ("false", "true"))
print("missing", *gap)
print("source order", *source_order)

# In-memory controls after digest/registry validation. Change the observation
# used for comparison, never the file or the stored evidence.
def changed_key(va, n):
    key = literal(va, n)
    return key[:-1] + "z" if va == 0x601e4d else key


assert keys(True, changed_key)[-2] == "unclez"
assert missing(dict.fromkeys(source_order), keys(True, changed_key)) != gap
print("REJECT uncles -> unclez at 601e4d")
for pc, index, mask in [(0x25383bf, -1, 0x18), (0x25383e0, 0, 1), (0x1720f28, -4, 1)]:
    original = code[pc]
    bad = bytearray(original.bytes)
    bad[index] ^= mask
    code[pc] = next(md.disasm(bad, pc))
    if pc == 0x1720f28:
        assert keys(True) == [k for k in present if k != "size"]
    else:
        assert not empty_path()
    print("REJECT", hex(pc), original.bytes.hex(), "->", bad.hex(), code[pc].mnemonic, code[pc].op_str)
    code[pc] = original
restored = json.loads(responses["0x19", "true"])
for test in (None, []):
    amended = dict(restored, uncles=test)
    assert missing(amended, present) == gap[:-1]
    assert (fragment in json.dumps(amended, separators=(",", ":"))) == (test == [])
print("source controls: null fills the name only, [] matches the fragment, 11 other keys still missing")
populated = sum(t != "pending" for t, b in responses)
print(json.dumps(dict(populated_cases=populated, populated_key_mismatches=populated,
                      present_fee_keys=len(present), shared_keys=len(set(present) & set(source_order)),
                      absent_keys=gap, pending_null=len(responses)-populated, identity_claim=False)))
