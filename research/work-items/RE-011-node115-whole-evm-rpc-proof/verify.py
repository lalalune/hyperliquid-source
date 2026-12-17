"""RE-011 #3922. Static route, resume and cancellation joins for node 115."""
import csv
import hashlib
import json
import re
import struct
import sys
from functools import cache
from pathlib import Path

import capstone as cs

if not __debug__:
    raise RuntimeError("run without -O")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__)
_, records, _ = fde_extents(data)
end = {x["start"]: x["end"] for x in records if x["section"] == ".text"}
del records
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# Fixed section offsets for this digest only (.rela.dyn, .text, .data.rel.ro).
rela = bytearray(data[0x6be8:0x6be8 + 0x163cc8])
slots = {va: 24*k for k, (va, kind, _) in enumerate(struct.iter_unpack("<QQQ", rela))
         if kind == 8}
scope = set()


def ptr(va):
    slot, kind, target = struct.unpack_from("<QQQ", rela, slots[va])
    assert slot == va and kind == 8 and target in end
    scope.add(target)
    return target


def layout(v):
    assert 0x63f3c20 <= v < 0x64df248 - 32
    assert v+8 not in slots and v+16 not in slots
    return struct.unpack_from("<QQ", data, v+8-0x2000)


@cache
def body(a):
    scope.add(a)
    code = list(md.disasm(data[a-4096:end[a]-4096], a))
    assert code[-1].address + code[-1].size == end[a], hex(a)
    return code


def rip(i):
    assert "rip" in i.op_str
    return i.address + i.size + i.disp


def one(seq):
    item, = seq
    return item


def at(code, va):
    return one(k for k, i in enumerate(code) if i.address == va)


def sequence(code, k, *ops):
    for i, op in zip(code[k:k+len(ops)], ops, strict=True):
        actual = i.mnemonic + " " + i.op_str
        assert actual == op, (hex(i.address), actual, op)


def dispatch(code, k, offset, base):
    # Four signed rel32 entries, indexed by the frame discriminant.
    block = code[k-8:k]
    table = rip(one(i for i in block if i.op_str.startswith("rcx, [rip")))
    assert 0x430400 <= table < 0xb9ea30
    ops = [i.mnemonic+" "+i.op_str for i in block]
    assert f"movzx eax, byte ptr [{base} + {offset:#x}]" in ops
    assert ops.index("movsxd rax, dword ptr [rcx + rax*4]") < ops.index("add rax, rcx")
    targets = [table+x for x in struct.unpack_from("<4i", data, table)]
    assert len(set(targets)) == 4
    return table, [at(code, va) for va in targets]


def cleanup(drop, state):
    outer = body(drop)
    sequence(outer, 4, f"movzx eax, byte ptr [rdi + {state:#x}]", "test eax, eax")
    assert [outer[j].mnemonic for j in (6, 8, 10)] == ["je", "jne", "call"]
    sequence(outer, 7, "cmp eax, 3")
    sequence(outer, 9, "lea rdi, [rbx + 0x48]")
    child = outer[10].operands[0].imm
    code = body(child)
    d = state-0x50
    sequence(code, 6, f"movzx eax, byte ptr [rdi + {d:#x}]", "test eax, eax")
    sequence(code, 9, "cmp eax, 3")
    assert [code[j].mnemonic for j in (8, 10, 15)] == ["je", "jne", "je"]
    sequence(code, 11, f"mov r15, qword ptr [rbx + {d-16:#x}]",
             f"mov r12, qword ptr [rbx + {d-8:#x}]", "mov rax, qword ptr [r12]",
             "test rax, rax")
    sequence(code, 16, "mov rdi, r15", "call rax", "mov rsi, qword ptr [r12 + 8]")
    assert code[15].operands[0].imm == code[18].address
    return child


def poll(v, cb):
    size, align = layout(v)
    assert size in (136, 144) and align == 8
    state = size-8
    for op in [f"byte ptr [rsp + {state:#x}], 0", f"edi, {size:#x}", f"edx, {size:#x}"]:
        assert any(i.mnemonic == "mov" and i.op_str == op for i in cb)
    p, drop = ptr(v+24), ptr(v)
    code = body(p)
    first, second = [k for k, i in enumerate(code) if i.mnemonic == "jmp" and i.op_str == "rax"]
    t, a = dispatch(code, first, state, "rsi")
    u, b = dispatch(code, second, state-8, "rbx")
    assert a[0] == first+1 and b[0] == second+1 and first < a[3] < second
    assert not any(i.mnemonic.startswith("j") for i in code[a[3]:second])
    call = one(k for k, i in enumerate(code) if i.mnemonic == "call"
               and i.op_str == "qword ptr [rax + 0x18]")
    load = one(j for j in range(call-8, call) if code[j].op_str.startswith("rax, [rip"))
    h = rip(code[load])
    length, alignment = layout(h)
    assert alignment in (8, 16) and length % alignment == 0
    assert any(i.op_str == f"edx, {length:#x}" for i in code[load-10:load])
    # Initial and resumed paths must pass the same pair to the same instruction.
    obj = code[load-1].op_str.split(", ")[1]
    base = code[load+1].op_str.split("[")[1].split(" ")[0]
    sequence(code, load-1, f"mov qword ptr [{base} + {state-24:#x}], {obj}")
    sequence(code, load+1, f"mov qword ptr [{base} + {state-16:#x}], rax")
    j = one(k for k in range(b[3], b[3]+5) if code[k].mnemonic == "jmp")
    sequence(code, j-2, f"mov {obj}, qword ptr [rbx + {state-24:#x}]",
             f"mov rax, qword ptr [rbx + {state-16:#x}]")
    join = at(code, code[j].operands[0].imm)
    assert load+1 < join < call
    assert any(i.op_str == f"rsi, {obj}" for i in code[join:call])
    assert all(i.mnemonic in ("lea", "mov") and not i.op_str.startswith("rax,")
               for i in code[load+1:call])
    assert code[load].mnemonic == "lea"
    child = cleanup(drop, state)
    handler, hd = ptr(h+24), ptr(h)
    print(f"  request={v:x}/{size} poll={p:x} switches={t:x},{u:x} resume={code[b[3]].address:x}"
          f" join={code[join].address:x} call={code[call].address:x} frame={h:x}/{length}/{alignment}"
          f" handler={handler:x} cancel={drop:x}>{child:x}>{hd:x}")
    return handler, h


router = body(0x2e38640)
sequence(router, at(router, 0x2e38f95), "mov rax, qword ptr [r13 - 0x18]",
         "cmp rax, 1", "je 0x2e3904c", "test rax, rax", "jne 0x2e39159",
         "mov rcx, qword ptr [r13 - 0x10]", "mov rax, qword ptr [r13 - 8]")
sequence(router, at(router, 0x2e39044), "call qword ptr [rax + 0x28]")
sequence(router, at(router, 0x2e39055), "mov r12, qword ptr [r13 - 8]")
sequence(router, at(router, 0x2e3913b), "call qword ptr [r12 + 0x28]", "mov rsi, rax",
         "mov rax, rdx", "mov qword ptr [rbx + 0xc0], rsi", "mov qword ptr [rbx + 0xc8], rax",
         "jmp 0x2e3870d")
sequence(router, at(router, 0x2e386ff), "mov rsi, qword ptr [rbx + 0xc0]",
         "mov rax, qword ptr [rbx + 0xc8]", "lea rdi, [rsp + 0x20]", "mov rdx, r15",
         "call qword ptr [rax + 0x18]")

src = ROOT / "src/evm-rpc/src"
names = re.findall(r'"(eth_\w+)"', (src/"method_router.rs").read_text().split(
    "pub const EVM_RPC_CORE_METHODS")[1].split("];")[0])
tags = re.findall(r"register!\((\d+), (true|false)\)", (src/"registration.rs").read_text())
builder = body(0x2a05f60)
loads = [j for j,i in enumerate(builder) if i.op_str.startswith("rdx, [rip")]
assert len(names) == len(tags) == len(loads) == 26
handlers = {}
synchronous = {}
for idx, k in enumerate(loads):
    literal = rip(builder[k])
    length = one(i.operands[1].imm for i in builder[k+1:k+4] if i.op_str.startswith("ecx,"))
    name = data[literal:literal+length].decode()
    assert name == names[idx]
    call = builder[k+4]
    assert call.mnemonic == "call" and call.bytes[0] == 0xe8
    reg = call.operands[0].imm
    code = body(reg)
    sequence(code, 9, "mov r14, rcx", "mov r15, rdx")
    assert code[26].mnemonic == "lea" and code[26].op_str.startswith("rax, [rip")
    table = rip(code[26])
    tag = code[28].operands[1].imm
    assert tags[idx] == (str(idx), ["false","true"][tag])
    sequence(code, 27, "mov qword ptr [rsp + 0x18], rax", f"mov qword ptr [rsp + 8], {tag}",
             "lea r8, [rsp + 8]", "mov rdi, rbx", "mov rsi, r12", "mov rdx, r15", "mov rcx, r14")
    assert code[34].mnemonic == "call" and ptr(rip(code[34])) == 0x2f1bce0
    callback = ptr(table+40)
    assert ptr(table+32) == callback
    print(f"{name} @{call.address:x} reg={reg:x} tag={tag} table={table:x} callback={callback:x}")
    cb = body(callback)
    if tag:
        j = one(k for k,i in enumerate(cb) if i.op_str.startswith("rdx, [rip"))
        assert cb[j].mnemonic == "lea"
        sequence(cb, j+1, "mov rax, rbx")
        assert cb[j+4].mnemonic == "ret"
        handlers[name] = poll(rip(cb[j]), cb)
    else:
        synchronous[name] = callback
assert len(handlers) == 15

# Compare target siblings only, never treating one as rebuilt implementation.
twins = []
for name, cb in synchronous.items():
    code = body(cb)
    direct = [i for i in code if i.mnemonic == "call" and i.op_str.startswith("0x2a")]
    for i in direct:
        dest = i.operands[0].imm
        assert dest in end
        scope.add(dest)
        print(f"sync {name} {i.address:x}>{dest:x}")
    if name == "eth_chainId":
        i = code[at(code, cb+0x2f)]
        assert i.mnemonic == "call" and rip(i) == 0x64e2200
        print(f"sync {name} {i.address:x} via {rip(i):x}>{ptr(rip(i)):x}")
    if end[cb]-cb != 479:
        continue
    raw = data[cb-4096:end[cb]-4096]
    normalized = bytearray(raw)
    targets = {}
    for i in code:
        if i.mnemonic != "call":
            continue
        offset = i.address-cb
        if i.bytes[0] == 0xe8:
            assert i.imm_size == 4
            targets[offset] = i.operands[0].imm
        else:
            assert i.bytes[:2] == b"\xff\x15" and i.disp_size == 4
            targets[offset] = rip(i)
        normalized[offset+i.size-4:offset+i.size] = bytes(4)
    assert len(targets) == 12 and targets[0x39] == one(direct).operands[0].imm
    print(f"sibling {name} {cb:x}", " ".join(f"+{o:x}>{d:x}" for o,d in targets.items()))
    del targets[0x39]
    if twins:
        ref, norm, refs = twins[0]
        diff = [j for j in range(479) if raw[j] != ref[j]]
        print(" raw differences from first", *diff)
        assert norm == normalized and refs == targets
    twins.append((raw, normalized, targets))
assert len(twins) == 3
count_sync = sum(end[a]-a for a in synchronous.values())
print("sync", len(synchronous), count_sync, "bytes")



# Independently constrain the handler slot by its downstream read family.
reads = {
    0x2a0b330: ["BlockByHash", "BlockByNumber"],
    0x2a0c920: ["TransactionByBlockHashAndIndex", "TransactionByBlockNumberAndIndex",
                "TransactionByHash"],
    0x2a0c2d0: ["BlockTransactionCountByHash", "BlockTransactionCountByNumber"],
    0x2a0b970: ["SystemTxsByBlockHash", "SystemTxsByBlockNumber"],
    0x2a0bf50: ["BlockReceipts"],
    0x2a0acc0: ["feeHistory"],
    0x2a04070: ["call", "estimateGas", "Logs"],
    0x2327aa0: ["TransactionReceipt"],
}


def calls(a, dest):
    return [i for i in body(a) if i.bytes[0] == 0xe8 and i.mnemonic == "call"
            and i.operands[0].imm == dest]


def binding(table, dest):
    edges = calls(ptr(table+24), dest)
    if len(edges) != 1:
        raise ValueError("handler/read mismatch")
    return edges[0].address


shared = 0x2a06530
helper = body(shared)
sequence(helper, 8, "call 0x232ae70", "test r14, r14", "je 0x2a066bc",
         "cmp qword ptr [r14 + 0x18], 0", "je 0x2a066bc")
hi, lo = (helper[j].operands[1].imm & ((1 << 64)-1) for j in (15, 19))
assert (lo, hi) == (0x37ae65ed6e200eef, 0xa65ad9692065030d)
control = rip(helper[17])
assert data[control:control+16] == bytes([hi >> 57])*16
sequence(helper, 20, "mov rsi, r15", "and rsi, rcx", "movdqu xmm2, xmmword ptr [rax + rsi]",
         "movdqa xmm3, xmm2", "pcmpeqb xmm3, xmm0", "pmovmskb edi, xmm3")
sequence(helper, 28, "tzcnt r9d, edi", "add r9, rsi", "and r9, rcx", "shl r9, 5",
         "mov r8, rax", "sub r8, r9", "mov r9, qword ptr [r8 - 0x18]", "xor r9, r15",
         "mov r10, qword ptr [r8 - 0x20]", "xor r10, r12", "or r10, r9", "je 0x2a065fb",
         "lea r8d, [rdi - 1]", "and r8w, di", "mov edi, r8d", "jne 0x2a065a9",
         "pcmpeqb xmm2, xmm1", "pmovmskb edi, xmm2", "test edi, edi", "jne 0x2a066bc",
         "add rsi, rdx", "add rsi, 0x10", "add rdx, 0x10", "jmp 0x2a06591")
sequence(helper, at(helper, 0x2a065fb), "mov rdi, qword ptr [r8 - 0x10]",
         "mov rax, qword ptr [r8 - 8]", "call qword ptr [rax + 0x28]", "mov r14, rax",
         "mov rdi, rsp", "mov rsi, rax", "call qword ptr [rdx + 0x18]", "test r14, r14",
         "je 0x2a066bc", "xor r12, qword ptr [rsp]", "xor r15, qword ptr [rsp + 8]",
         "or r15, r12", "jne 0x2a066bc", "movzx eax, byte ptr [r14 + 0x10]",
         "mov byte ptr [rsp + 0x88], al", "movups xmm0, xmmword ptr [r14]",
         "movups xmmword ptr [rsp + 0x78], xmm0")
sequence(helper, at(helper, 0x2a066bc), "mov byte ptr [rbx + 0x10], 0x25",
         "movabs rax, 0x8000000000000000", "mov qword ptr [rbx], rax",
         "lea rdi, [rsp + 0x90]", "call 0x29e4c10")
print(f"lookup={shared:x} key={hi:x}:{lo:x} control={control:x} byte={hi>>57:x}")
scope.update((0x232ae70, 0x29e4c10))
seen = set()
for dest, suffixes in reads.items():
    scope.add(dest)
    for suffix in suffixes:
        name = ("eth_get" if suffix[0].isupper() else "eth_") + suffix
        a, table = handlers[name]
        edge = binding(table, dest)
        seen.add(name)
        hits = calls(a, shared)
        assert len(hits) == int(name not in ("eth_call", "eth_estimateGas"))
        test = "-"
        if hits:
            code = body(a)
            j = at(code, hits[0].address)
            arg = one(i for i in code[j-2:j] if i.op_str.startswith("rdi, "))
            assert arg.mnemonic == "lea" or (arg.mnemonic == "mov" and arg.op_str == "rdi, rsp")
            loc = arg.op_str[5:] if arg.mnemonic == "lea" else "[rsp]"
            sequence(code, j+1, f"mov rax, qword ptr {loc}")
            if code[j+3].mnemonic == "neg":
                sequence(code, j+2, "mov rcx, rax", "neg rcx")
                assert code[j+4].mnemonic in ("jo", "jno")
            else:
                sequence(code, j+2, "movabs rcx, 0x8000000000000000", "cmp rax, rcx")
                assert code[j+4].mnemonic in ("je", "jne")
            at(code, code[j+4].operands[0].imm)
            test = f"{hits[0].address:x}/{code[j+4].mnemonic}"
        print(f"{name} lookup/test={test} edge={edge:x}>{dest:x}")
assert seen == set(handlers)
for dest, parents in [(0x2a0bf50, [0x2a0b330, 0x2a0c920, 0x2a0c2d0, 0x2a0b970]),
                      (0x232dff0, [0x2a0b970]),
                      (0x2327e80, [0x2a0b330, 0x2a0c920, 0x2a0c2d0, 0x2a238e0,
                                   0x2a26d40, 0x2a2cb70])]:
    scope.add(dest)
    for a in parents:
        edges = calls(a, dest)
        assert edges
        print(f"callee={dest:x} from={a:x}", " ".join(f"{i.address:x}" for i in edges))

# Mutate actual Elf64_Rela addend, preserving FDE validity and both dimensions.
v = handlers["eth_getBlockByHash"][1]
other = handlers["eth_getBlockTransactionCountByHash"][1]
assert layout(v) == layout(other)
offset = slots[v+24]+16
saved = rela[offset:offset+8]
struct.pack_into("<Q", rela, offset, ptr(other+24))
try:
    binding(v, 0x2a0b330)
except ValueError as exc:
    assert str(exc) == "handler/read mismatch"
    print("REJECT same-layout RELATIVE swap", hex(v+24), hex(ptr(v+24)), exc)
else:
    raise AssertionError("accepted wrong poll")
finally:
    rela[offset:offset+8] = saved
binding(v, 0x2a0b330)

# Snapshot comparison only. No scope discovery via registry labels.
mapped = HERE.with_name("RE-011-node115-evm-rpc-mapped-inventory") / "inventory.tsv"
with mapped.open() as f:
    inventory = {int(x["start_va"],16):int(x["end_va"],16)
                 for x in csv.DictReader(f, delimiter="\t")}
assert all(end[a] == b for a,b in inventory.items())
catalogue = json.loads((ROOT/"research/catalogue/byte-coverage.json").read_bytes())
windows = {w["start"]: w for w in catalogue["windows"] if w["target"] == "node115"
           and w["start"] in scope | inventory.keys() and end[w["start"]] == w["end"]}
for a,w in windows.items():
    assert hashlib.sha256(data[a-4096:end[a]-4096]).hexdigest() == w["target_body_sha256"]
registry = json.loads((ROOT/"research/byte-windows.json").read_bytes())
live = set()
for path in [None, *registry["shards"]]:
    rows = registry["windows"] if path is None else json.loads((ROOT/path).read_bytes())["windows"]
    live.update(x["start"] for x in rows if x["target"] == "node115"
                and x["start"] in scope | inventory.keys() and end[x["start"]] == x["end"])


def count(label, group):
    print(label, len(group), sum(end[a]-a for a in group), "bytes")


count("mapped", inventory)
count("mapped/catalogue", inventory.keys() & windows.keys())
count("selected", scope)
count("selected/mapped", scope & inventory.keys())
for component in sorted({windows[a]["component"] for a in scope & windows.keys()}):
    count("selected/"+component, {a for a in scope & windows.keys()
                                  if windows[a]["component"] == component})
count("selected/no catalogue", scope - windows.keys())
count("outside mapped and catalogue", scope - inventory.keys() - windows.keys())
count("combined leads", scope | inventory.keys())
print("registry-only", *map(hex, sorted(live - windows.keys())))
print("catalogue-only", *map(hex, sorted(windows.keys() - live)))
for a in sorted(scope):
    if a not in inventory or a not in windows:
        print(f"{a:x}..{end[a]:x} {end[a]-a} mapped={int(a in inventory)}",
              windows.get(a,{}).get("component","-"))
