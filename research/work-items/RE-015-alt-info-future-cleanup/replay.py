"""Resolve #115 ABCI future constructor cleanup calls from dispatcher vtables."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
ELF = runpy.run_path(str(ITEMS / "RE-008-node115-staking-state-field-visitors/verify.py"))
PREV = ITEMS / "RE-012-i3921-info-api-reference-placements"
WAVE = ITEMS / "RE-015-node115-stream-f-logic-wave3-byte-matches"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPATCH = 0x29738e0
REPORT = f"research/work-items/{HERE.name}/linked-comparison.json"
CODE = f"research/work-items/{HERE.name}/linked.bin"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, va):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(decoder.disasm(data, va))
    require(instructions and instructions[-1].address + instructions[-1].size == va + len(data),
            "partial instruction stream")
    return instructions


def witnesses(target, constructors):
    start, end = target.fde_extent(DISPATCH)
    require(end == 0x2977559, "dispatcher bounds")
    data = target.read(start, end - start)
    instructions = decode(data, start)
    section = target.section(".data.rel.ro")
    groups = {a: [] for a in constructors}
    for i, call in enumerate(instructions):
        if call.mnemonic != "call" or call.bytes[0] != 0xe8:
            continue
        ctor = call.address + 5 + struct.unpack_from("<i", call.bytes, 1)[0]
        if ctor not in groups:
            continue
        copy, store, lea, meta = instructions[i+1:i+5]
        require(copy.mnemonic == "mov" and copy.op_str in ("rsi, rax", "rdi, rax")
                and store.bytes == bytes.fromhex("488983d0000000")
                and lea.bytes[:3] == bytes.fromhex("488d05")
                and meta.bytes == bytes.fromhex("488983d8000000"), "future pair stores")
        table = lea.address + lea.size + struct.unpack_from("<i", lea.bytes, 3)[0]
        require(section["addr"] <= table <= section["addr"] + section["size"] - 32
                and table % 8 == 0, "table outside relro")
        drop = target.relative[table]
        poll = target.relative[table + 24]
        size, align = struct.unpack("<QQ", target.read(table + 8, 16))
        require(align == 8 and size % align == 0 and poll != drop, "vtable layout")
        for entry in (drop, poll):
            require(entry not in constructors, "recursive witness")
            target.fde_extent(entry)
        groups[ctor].append(dict(call=call.address, lea=lea.address, table=table,
                                 size=size, align=align, drop=drop, poll=poll))
    require(len({x["table"] for group in groups.values() for x in group}) == 48, "table count")
    return groups, sha(data)


def predict(group, code):
    choices = {(x["size"], x["drop"]) for x in group}
    require(len(choices) == 1, "conflicting or absent witnesses")
    size, drop = choices.pop()
    ins = decode(code, 0)
    # First allocation uses the future's exact layout. The cold path passes (align, size).
    args = [i.op_str for i in ins if i.mnemonic == "mov" and i.op_str.startswith("edi, ")]
    require(args == [f"edi, {size:#x}", "edi, 8"]
            and any(i.mnemonic == "mov" and i.op_str == f"esi, {size:#x}" for i in ins),
            "allocation size mismatch")
    return drop


def verify_object(path, ctors):
    obj = ELF["Object"](path.read_bytes())
    for r in ctors.values():
        symbol, = [s for s in obj.symbols if s["name"] == r["symbol"]]
        index = symbol["shndx"]
        off = obj.sections[index]["offset"] + symbol["value"]
        require(sha(obj.data[off:off+symbol["size"]]) == r["compiled_body_sha256"], "compiler bytes")
        fields = sorted((x["offset"], x["kind"], x["addend"]) for x in obj.relocations[index])
        require(fields == sorted((x["offset"], x["type"], x["addend"]) for x in r["relocations"]),
                "compiler relocations")
    print("Wave 3 object agrees on all 12 symbols, bodies and relocation lists")


def replay(write=False, obj=None):
    image = (ROOT / ELF["TARGET_REL"]).read_bytes()
    require(sha(image) == DIGEST, "wrong target")
    target = ELF["Target"](image)
    wave = json.loads((WAVE / "records.json").read_bytes())
    ctors = {int(r["start"], 16): r for r in wave["windows"] if "Box::pin ctor" in r["label"]}
    require(len(ctors) == 12 and wave["target_sha256"] == DIGEST, "wave scope")
    if obj:
        verify_object(obj, ctors)
    groups, dispatcher_hash = witnesses(target, ctors)
    previous = json.loads((PREV / "linked-comparison.json").read_bytes())
    prior = (PREV / "linked-code.bin").read_bytes()
    plans = []
    for r in previous["records"]:
        start = r["start"]
        if start not in ctors:
            continue
        off = r["source_offset"]
        code = prior[off:off+r["bytes"]]
        require(sha(code) == r["source_body_sha256"] and
                r["prior_source_body_sha256"] == ctors[start]["compiled_body_sha256"], "input hash")
        field, = r["relocations"]
        p = field["offset"]
        require(field == dict(offset=p, kind=4, width=4, addend=-4)
                and code[p-1:p+4] == b"\xe8" + bytes(4), "unresolved PLT32")
        dest = predict(groups[start], code)
        body = bytearray(code)
        struct.pack_into("<i", body, p, dest - start - p - 4)
        plans.append((r, code, body, p, dest))
    require(len(plans) == len(ctors), "missing constructor")

    # Read the twelve native bodies only after all predictions have been made.
    result, linked = [], bytearray()
    for r, code, body, p, dest in plans:
        start = r["start"]
        require(target.fde_extent(start) == (start, r["end"]), "constructor FDE")
        native = target.read(start, len(body))
        require(sha(native) == r["target_body_sha256"] and body == native, hex(start))
        diffs = [i for i, (x, y) in enumerate(zip(code, native, strict=True)) if x != y]
        require(diffs and set(diffs) <= set(range(p, p+4)), "unexpected difference")
        shifted = body.copy()
        struct.pack_into("<i", shifted, p, dest + 8 - start - p - 4)
        bad = body.copy()
        bad[p-1] ^= 1
        require(shifted != native and bad != native, "mutation passed")
        result.append(dict(id=r["id"], start=start, end=r["end"], symbol=ctors[start]["symbol"],
                           prior_sha256=sha(code), differences=diffs, field=p, destination=dest,
                           witnesses=groups[start], source=dict(path=CODE, encoding="binary",
                           offset=len(linked), body_sha256=sha(body))))
        linked.extend(body)
    stats = dict(windows=len(result), bytes=len(linked), gain=sum(len(r["differences"]) for r in result),
                 calls=sum(len(r["witnesses"]) for r in result), drops=len({r["destination"] for r in result}))
    report = dict(target_sha256=DIGEST, dispatcher=DISPATCH, dispatcher_sha256=dispatcher_hash,
                  stats=stats, records=result)
    files = {REPORT: (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(), CODE: linked}
    if write:
        register(result, files)
    else:
        for path, data in files.items():
            require((ROOT / path).read_bytes() == data, path)
    print(HERE.name, DIGEST, stats, "shift and opcode controls passed")
    return report


def register(result, files):
    path = ROOT / "research/byte-windows.json"
    registry = json.loads(path.read_bytes())
    rows = {r["id"]: r for r in result}
    changed = 0
    for i, row in enumerate(registry["windows"]):
        if row["id"] not in rows:
            continue
        r = rows[row["id"]]
        old = row["prior_candidate"] if row["evidence"] == REPORT else row
        require(old["component"] == "info-api" and old["source"]["body_sha256"] == r["prior_sha256"]
                and old["target_body_sha256"] == r["source"]["body_sha256"]
                and (old["start"], old["end"]) == (r["start"], r["end"]), "upstream changed")
        registry["windows"][i] = dict(old, prior_candidate=old, source=r["source"],
                                      evidence=REPORT, relocations=None)
        changed += 1
    require(changed == len(rows), "registry count")
    for filename, data in files.items():
        (ROOT / filename).write_bytes(data)
        registry["evidence_sha256"][filename] = sha(data)
    path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--object", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    replay(args.write, args.object)
