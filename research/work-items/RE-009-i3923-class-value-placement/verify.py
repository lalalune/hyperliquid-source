"""Predict each #115 class-value function using its sibling and .rodata."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

BASE = ROOT / "research/work-items/RE-009-node115-class-value"
STARTS = (0x5575680, 0x5575f60)
SIZE = 2269


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def symbol(name):
    # Only the Rust crate hashes, anonymous object hashes and ThinLTO suffixes vary.
    return re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+|(?<=anon\.)[0-9a-f]{32}", "", name)


def load():
    source = (BASE / "bodies.bin").read_bytes()
    models = json.loads((BASE / "records.json").read_bytes())["models"]
    require(len(source) == SIZE*2 and len(models) == 2, "source count")
    cases = []
    for i, model in enumerate(models):
        start = STARTS[i]
        raw = source[i*SIZE:(i+1)*SIZE]
        require(int(model["address"], 16) == start and int(model["end"], 16) == start+SIZE
                and model["source_offset"] == i*SIZE and digest(raw) == model["body_sha256"], "object")
        # Project only compiler metadata. No observed destinations or slots.
        fields = [(r["offset"], r["kind"], r["addend"], symbol(r["symbol"]), tuple(r.get("table", ())))
                  for r in model["fields"]]
        end = 0
        for pos, kind, add, name, arms in fields:
            require(pos >= end and raw[pos:pos+4] == bytes(4), "field placeholder")
            require(kind in (2, 4, 9)
                    and (add == -4 or (kind == 2 and add == 116 and "7DEFAULT" in name)),
                    "field kind/addend")
            require(not arms or (len(arms) == 5 and len(set(arms)) == 5
                                 and all(0 <= arm < SIZE for arm in arms)), "table arms")
            end = pos + 4
        cases.append((start, raw, fields))
    require(cases[0][2] == cases[1][2], "unpaired fields")
    return cases


def find_table(section, address, start, arms):
    require(len(arms) == 5 and all(0 <= arm < SIZE for arm in arms), "table arms")
    require(address % 4 == 0, "section alignment")
    matches = []
    first = start + arms[0] - address
    words = memoryview(section)[:len(section)//4*4]
    for i, (delta,) in enumerate(struct.iter_unpack("<i", words)):
        if delta != first - 4*i or 4*i + 20 > len(words):
            continue
        base = address + 4*i
        offsets = struct.unpack_from("<5i", words, 4*i)
        if all(base + x == start + arm for x, arm in zip(offsets, arms)):
            matches.append(base)
    require(len(matches) == 1, "jump table is absent or ambiguous")
    return matches[0]


def predict(case, peer, peer_body, rodata, ro_address):
    start, raw, fields = case
    other, _, peer_fields = peer
    require((start, other) in (STARTS, STARTS[::-1]) and len(peer_body) == len(raw) == SIZE, "pair")
    require(fields == peer_fields and len(fields) == 68, "field correspondence")
    out, log, defaults = bytearray(raw), [], set()
    end = 0
    for pos, kind, add, name, arms in fields:
        require(pos >= end and kind in (2, 4, 9) and raw[pos:pos+4] == bytes(4), "placeholder")
        require(add == -4 or (kind == 2 and add == 116 and "7DEFAULT" in name), "addend")
        if arms:
            require(kind == 2 and pos == 30, "table position")
            dest = find_table(rodata, ro_address, start, arms)
        else:
            disp, = struct.unpack_from("<i", peer_body, pos)
            dest = other + pos + disp - add
        if "7DEFAULT" in name:
            defaults.add(dest)
        struct.pack_into("<i", out, pos, dest + add - (start + pos))
        log.append(dict(offset=pos, kind=kind, addend=add, symbol_address=hex(dest),
                        basis="table" if arms else "peer"))
        end = pos + 4
    require(len(defaults) == 1 and sum(x["basis"] == "table" for x in log) == 1, "shared static or table")
    return bytes(out), log


def layout(first, second):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    changed, decoded = [], 0
    for left, right in zip(decoder.disasm(first, 0), decoder.disasm(second, 0), strict=True):
        require(left.address == right.address and left.size == right.size, "instruction boundary")
        decoded += left.size
        if left.bytes == right.bytes:
            continue
        immediate = left.mnemonic == "add"
        pos = left.imm_offset if immediate else left.disp_offset
        size = left.imm_size if immediate else left.disp_size
        require(size == 4 and pos > 0 and left.bytes[:pos] == right.bytes[:pos]
                and left.bytes[pos+4:] == right.bytes[pos+4:], "layout field")
        a, = struct.unpack_from("<i", left.bytes, pos)
        b, = struct.unpack_from("<i", right.bytes, pos)
        require(b - a == 0xb70, "layout delta")
        changed.append(dict(offset=left.address+pos, kind="immediate" if immediate else "displacement",
                            first=a, second=b))
    require(decoded == SIZE and len(changed) == 17, "layout count")
    return changed


def calculate(image):
    cases = load()
    changes = layout(cases[0][1], cases[1][1])
    section, = [s for s in uc.sections(image.data) if s["name"] == ".rodata"]
    at = section["offset"]
    data = memoryview(image.data)[at:at+section["size"]]
    output, records = bytearray(), []
    for i, case in enumerate(cases):
        start, raw, _ = case
        peer = cases[1-i]
        require(image.fdes[start]["end"] == start+SIZE, "FDE extent")
        linked, log = predict(case, peer, image.body(peer[0], SIZE), data, section["address"])
        target = image.body(start, SIZE)
        require(linked == target, "linked body")
        records.append(dict(start=start, peer=peer[0], offset=len(output), source_sha256=digest(raw),
                            linked_sha256=digest(linked), raw_before=sum(x == y for x, y in zip(raw, target)),
                            raw_after=SIZE, fields=log))
        output.extend(linked)
    return bytes(output), dict(target_sha256=uc.SHA256, layout=changes, records=records)


if __name__ == "__main__":
    linked, report = calculate(uc.load_target())
    require((HERE / "linked.bin").read_bytes() == linked, "linked output")
    require(json.loads((HERE / "records.json").read_bytes()) == report, "report")
    print("Class values: 4087 -> 4538/4538, 134 peer fields and two unique jump tables")
