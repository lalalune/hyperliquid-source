"""Static #115 store extraction and comparison with independently compiled Rust."""
import hashlib
import subprocess
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import numeric_selector115_rust as policy

START = 0x46AA760
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(blob, start):
    rows = {i.address: i for i in decoder.disasm(blob, start)}
    check(sum(i.size for i in rows.values()) == len(blob), "incomplete decode")
    return rows


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def stores(rows, start, count, base):
    fields = []
    pc = start
    for _ in range(count):
        i = rows[pc]
        dst, src = i.operands
        check(i.mnemonic == "mov" and dst.type == cs.CS_OP_MEM
              and i.reg_name(dst.mem.base) == base and not dst.mem.index,
              "unexpected result store")
        check(src.type in (cs.CS_OP_REG, cs.CS_OP_IMM), "unexpected source")
        value = src.imm if src.type == cs.CS_OP_IMM else i.reg_name(src.reg)
        fields.append((dst.mem.disp, dst.size, value))
        pc += i.size
    return fields


def copy_fields(rows):
    first = stores(rows, 0x46AA807, 4, "r12")
    second = stores(rows, 0x46AA857, 4, "rdi")
    check(first == second, "fallback stores disagree")
    return first


def expected(fields, bindings):
    parts = []
    for fill in (0xa5, 0x5a):
        out = bytearray([fill] * 32)
        for offset, width, src in fields:
            value = bindings.get(src, src)
            out[offset:offset + width] = value.to_bytes(width, "little")
        parts.append(out.hex())
    return "".join(parts)


EXPECTED_BASE_TXT_EXACT = ['73554a0fc5dfef8d45202e6e06b6f009c626c443']

def base_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BASE_TXT_EXACT else 'base.txt'

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'rustc 1.95.0 (59807616e 2026-04-14)', 'caller FDE 2c6fa00..2c6fdac', '2c6fa2d e82eada301 call 0x46aa760', '2c6fa32 0fb7ac2480000000 movzx ebp, word ptr [rsp + 0x80]', '2c6fa3a 81fda2010000 cmp ebp, 0x1a2', '2c6fa40 7533 jne 0x2c6fa75', 'caller FDE 2c6fdb0..2c7015c', '2c6fddd e87ea9a301 call 0x46aa760', '2c6fde2 0fb7ac2480000000 movzx ebp, word ptr [rsp + 0x80]', '2c6fdea 81fda2010000 cmp ebp, 0x1a2', '2c6fdf0 7533 jne 0x2c6fe25', "selector FDE {'start': '0x46aa760', 'end': '0x46aab78', 'bytes': 1048, 'instructions': 269, 'sha256': 'd4de800d59c4dbc15b6ef91d12482a0174f95298c9b682c0f1d077b61138d98d', 'frames': {'fde': {'va': '0xef3c48', 'bytes_hex': '4800000074cd2400106b7b031804000000410e10420e18420e20420e28420e30410e38440e7083078c068d058e048f0386020310010e38410e30420e28420e20420e18420e10410e08410e70'}, 'cie': {'va': '0xca6ed8', 'bytes_hex': '1400000000000000017a5200017810011b0c070890010000'}}}", '46aa760 55 push rbp', '46aa761 4157 push r15', '46aa763 4156 push r14', '46aa765 4155 push r13', '46aa767 4154 push r12', '46aa769 53 push rbx', '46aa76a 4883ec38 sub rsp, 0x38', '46aa76e 4889d3 mov rbx, rdx', '46aa771 41be01000000 mov r14d, 1', '46aa777 4885d2 test rdx, rdx', '46aa77a 0f84d7000000 je 0x46aa857', '46aa7da 4989f7 mov r15, rsi', '46aa7dd 4989fc mov r12, rdi', '46aa7e0 4889df mov rdi, rbx', '46aa7e3 ff15974ce301 call qword ptr [rip + 0x1e34c97]', '46aa7e9 4885c0 test rax, rax', '46aa7ec 0f8456030000 je 0x46aab48', '46aa7f2 4989c6 mov r14, rax', '46aa7f5 4889c7 mov rdi, rax', '46aa7f8 4c89fe mov rsi, r15', '46aa7fb 4889da mov rdx, rbx', '46aa7fe ff15044de301 call qword ptr [rip + 0x1e34d04]', '46aa804 4c89e7 mov rdi, r12', '46aa807 6641c704246800 mov word ptr [r12], 0x68', '46aa80e 49895c2408 mov qword ptr [r12 + 8], rbx', '46aa813 4d89742410 mov qword ptr [r12 + 0x10], r14', '46aa818 49895c2418 mov qword ptr [r12 + 0x18], rbx', '46aa81d eb58 jmp 0x46aa877', '46aa81f 4885db test rbx, rbx', '46aa822 0f88a9020000 js 0x46aaad1', '46aa828 742d je 0x46aa857', '46aa82a 4989f7 mov r15, rsi', '46aa82d 4989fc mov r12, rdi', '46aa830 4889df mov rdi, rbx', '46aa833 ff15474ce301 call qword ptr [rip + 0x1e34c47]', '46aa839 4885c0 test rax, rax', '46aa83c 0f8406030000 je 0x46aab48', '46aa842 4989c6 mov r14, rax', '46aa845 4889c7 mov rdi, rax', '46aa848 4c89fe mov rsi, r15', '46aa84b 4889da mov rdx, rbx', '46aa84e ff15b44ce301 call qword ptr [rip + 0x1e34cb4]', '46aa854 4c89e7 mov rdi, r12', '46aa857 66c7076800 mov word ptr [rdi], 0x68', '46aa85c 48895f08 mov qword ptr [rdi + 8], rbx', '46aa860 4c897710 mov qword ptr [rdi + 0x10], r14', '46aa864 48895f18 mov qword ptr [rdi + 0x18], rbx', '46aa868 eb0d jmp 0x46aa877', '46aa86a 48c7470800000000 mov qword ptr [rdi + 8], 0', '46aa872 66c707a201 mov word ptr [rdi], 0x1a2', '46aa877 4889f8 mov rax, rdi', '46aa87a 4883c438 add rsp, 0x38', '46aa87e 5b pop rbx', '46aa87f 415c pop r12', '46aa881 415d pop r13', '46aa883 415e pop r14', '46aa885 415f pop r15', '46aa887 5d pop rbp', '46aa888 c3 ret', '46aab3f 48894f08 mov qword ptr [rdi + 8], rcx', '46aab43 e92afdffff jmp 0x46aa872', "relocations {'105772160': {'kind': 8, 'symbol_index': 0, 'addend': 104159280, 'symbol': None}, '105772296': {'kind': 6, 'symbol_index': 7, 'addend': 0, 'symbol': 'memcpy'}}", 'allocation helper FDE 6355830..63558f2', '6355830 f30f1efa endbr64', '6355834 4881ff00100000 cmp rdi, 0x1000', '635583b 0f877f000000 ja 0x63558c0', '0x46aa864 +24 -> +16 rejected: fallback stores disagree', 'cargo +1.95.0 build --release --offline --locked -j2 --manifest-path src/node115-numeric-selector/owned/Cargo.toml --target-dir work/41-target --example compare', 'special 505552522f55534443 a201a5a5a5a5a5a50000000000000000a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5', 'empty  6800a5a5a5a5a5a5000000000000000001000000000000000000000000000000', 'numeric 2330 a201a5a5a5a5a5a500e1f50500000000a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5', 'copied 4030 6800a5a5a5a5a5a5020000000000000000000000000000000200000000000000', "{'empty': 1, 'copied': 29102, 'special': 1, 'numeric': 4255} prefixes 66718 mismatches 0", 'normalized Rust stdout sha256 271d2b670d839c892893db2e16c21d055e56986aa972847cfac5cb092288f54a']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if base_txt_exact_mismatch(open(_exact_dir / 'base.txt').read().splitlines()):
        raise AssertionError('base.txt exact mismatch')
    if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
        raise AssertionError('offline.txt exact mismatch')
    data = Path(policy.BINARY).read_bytes()
    params, table, record = policy.native_record(data)
    image = policy.engine.Image(data)
    print("RE-001 #3906 node115", record["target_sha256"], "capstone", cs.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    _, frames = policy.eh_frame_records(data)
    for start, stop, site in [(0x2C6FA00, 0x2C6FDAC, 0x2C6FA2D),
                              (0x2C6FDB0, 0x2C7015C, 0x2C6FDDD)]:
        check([f["end"] for f in frames if f["start"] == start] == [stop], "caller FDE")
        caller = decode(image.read(start, stop - start), start)
        print(f"caller FDE {start:x}..{stop:x}")
        call = caller[site]
        check(call.mnemonic == "call" and call.operands[0].imm == START, "xref")
        for pc in (site, site + 5, site + 13, site + 19):
            show(caller[pc])
    body = image.read(START, 1048)
    rows = decode(body, START)
    print("selector FDE", record["owner"])
    for pc, i in rows.items():
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in rows,
                  f"branch outside decoded CFG at {pc:x}")
        if (pc <= 0x46AA77A or 0x46AA7DA <= pc <= 0x46AA888
                or 0x46AAB3F <= pc <= 0x46AAB43):
            show(i)
    for pc, target in [(0x46AA77A, 0x46AA857), (0x46AA81D, 0x46AA877),
                       (0x46AA868, 0x46AA877), (0x46AAB43, 0x46AA872)]:
        check(rows[pc].operands[0].imm == target, "result edge")
    print("relocations", {k: v for k, v in record["relocations"].items()
                          if int(k) in (0x64df480, 0x64df508)})
    for pc in (0x46aa7e3, 0x46aa833):
        call = rows[pc]
        slot = pc + call.size + call.operands[0].mem.disp
        check(slot == 0x64df480 and call.mnemonic == "call", "allocation slot")
    helper = record["relocations"][str(slot)]["addend"]
    check(helper == 0x6355830 and [f["end"] for f in frames if f["start"] == helper]
          == [0x63558f2], "allocation helper FDE")
    entry = decode(image.read(helper, 194), helper)
    print("allocation helper FDE 6355830..63558f2")
    for pc in (helper, helper + 4, helper + 11):
        show(entry[pc])
    check(entry[helper + 4].op_str == "rdi, 0x1000"
          and entry[helper + 11].mnemonic == "ja"
          and entry[helper + 11].operands[0].imm in entry, "size gate")
    copy = copy_fields(rows)
    special = stores(rows, 0x46AA86A, 2, "rdi")
    numeric = stores(rows, 0x46AAB3F, 1, "rdi") + special[1:]
    empty_address = rows[0x46AA771].operands[1].imm

    # Change the last length store displacement +24 to +16 in one real exit.
    changed = bytearray(body)
    offset = 0x46AA864 - START + rows[0x46AA864].size - 1
    check(changed[offset] == 24, "mutation anchor")
    changed[offset] = 16
    try:
        copy_fields(decode(bytes(changed), START))
    except ValueError as error:
        check(str(error) == "fallback stores disagree", "unexpected rejection")
        print("0x46aa864 +24 -> +16 rejected:", error)
    else:
        raise ValueError("corrupt store accepted")

    command = ("cargo +1.95.0 build --release --offline --locked -j2 "
               "--manifest-path src/node115-numeric-selector/owned/Cargo.toml "
               "--target-dir work/41-target --example compare")
    print(command)
    subprocess.run(command.split(), check=True)
    cases = list(policy.corpus())
    cases.extend(b"X" * n for n in (4095, 4096, 4097))
    output = subprocess.check_output(["work/41-target/release/examples/compare"],
                                     input="".join(x.hex() + "\n" for x in cases), text=True)
    counts = dict(empty=0, copied=0, special=0, numeric=0)
    for payload, actual in zip(cases, output.splitlines(), strict=True):
        result = policy.native.numeric_projection(payload, params, table)
        if "value" in result:
            kind = "special" if payload == b"PURR/USDC" else "numeric"
            want = expected(special if kind == "special" else numeric, {"rcx": result["value"]})
        else:
            kind = "copied" if payload else "empty"
            want = expected(copy, {"rbx": len(payload), "r14": 0 if payload else empty_address})
        check(actual == want, f"{payload[:32]!r}: {actual} != {want}")
        if not counts[kind]:
            print(kind, payload[:32].hex(), actual[:64])
        counts[kind] += 1
    check(all(counts.values()), "missing exit")
    print(counts, "prefixes", 2 * len(cases), "mismatches 0")
    print("normalized Rust stdout sha256", hashlib.sha256(output.encode()).hexdigest())


if __name__ == "__main__":
    main()
