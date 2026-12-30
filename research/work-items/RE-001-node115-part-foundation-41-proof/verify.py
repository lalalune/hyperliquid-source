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
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)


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


def main():
    data = Path(policy.BINARY).read_bytes()
    params, table, record = policy.native_record(data)
    image = policy.engine.Image(data)
    print("RE-001 #3906 node115", record["target_sha256"], "capstone", cs.__version__, flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    _, frames = policy.eh_frame_records(data)
    for start, stop, site in [(0x2C6FA00, 0x2C6FDAC, 0x2C6FA2D),
                              (0x2C6FDB0, 0x2C7015C, 0x2C6FDDD)]:
        check([f["end"] for f in frames if f["start"] == start] == [stop], "caller FDE")
        caller = decode(image.read(start, stop - start), start)
        print(f"caller FDE {start:x}..{stop:x}", flush=True)
        call = caller[site]
        check(call.mnemonic == "call" and call.operands[0].imm == START, "xref")
        for pc in (site, site + 5, site + 13, site + 19):
            show(caller[pc])
    body = image.read(START, 1048)
    rows = decode(body, START)
    print("selector FDE", record["owner"], flush=True)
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
                          if int(k) in (0x64df480, 0x64df508)}, flush=True)
    for pc in (0x46aa7e3, 0x46aa833):
        call = rows[pc]
        slot = pc + call.size + call.operands[0].mem.disp
        check(slot == 0x64df480 and call.mnemonic == "call", "allocation slot")
    helper = record["relocations"][str(slot)]["addend"]
    check(helper == 0x6355830 and [f["end"] for f in frames if f["start"] == helper]
          == [0x63558f2], "allocation helper FDE")
    entry = decode(image.read(helper, 194), helper)
    print("allocation helper FDE 6355830..63558f2", flush=True)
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
        print("0x46aa864 +24 -> +16 rejected:", error, flush=True)
    else:
        raise ValueError("corrupt store accepted")

    command = ("cargo +1.95.0 build --release --offline --locked -j2 "
               "--manifest-path src/node115-numeric-selector/owned/Cargo.toml "
               "--target-dir work/41-target --example compare")
    print(command, flush=True)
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
            print(kind, payload[:32].hex(), actual[:64], flush=True)
        counts[kind] += 1
    check(all(counts.values()), "missing exit")
    print(counts, "prefixes", 2 * len(cases), "mismatches 0", flush=True)
    print("normalized Rust stdout sha256", hashlib.sha256(output.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
