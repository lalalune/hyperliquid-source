"""Static node #115 round pruning comparison. Never execute the target."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START = 0x28AD910
SIZE = 2374
SLOTS = {0x64df498: ("handle_error", "0x141e264"), 0x64df480: ("_rjem_malloc", "0x6355830"),
         0x64df4a0: ("_rjem_sdallocx", "0x635de30"), 0x64e6ab8: ("grow_one", "0x5962380"),
         0x64df4c0: ("panic_in_cleanup", "0x1680cab")}
CONSTANTS = {0x451210: "00003043000030450000000000000000",
             0x450170: "00000000000030430000000000003045", 0x4592b0: "000000000000f03f"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compare(target, body, fields, frame, control):
    require(len(body) == target.fdes[START]["end"] - START == SIZE, "extent")
    native = target.body(START, SIZE)
    require(control["size"] == 2301 and "BTreeMap" in control["inline"], "inline control")
    linked = target.frame(START)
    for key in (*uc.FIELDS, "sites"):
        value = linked[key]
        expected = value.hex() if isinstance(value, bytes) else json.loads(json.dumps(value))
        require(frame[key] == expected, "unwind " + key)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ops = {i.address + i.size: i for i in decoder.disasm(body, 0)}
    require(len(ops) == 515 and SIZE in ops and sum(i.mnemonic == "call" for i in ops.values()) == 32,
            "instructions")
    require(Counter(f[1] for f in fields) == {4: 20, 9: 12, 2: 3}, "field count")
    out = bytearray(body)
    destinations, occupied = [], set()
    for off, kind, add, name in fields:
        ins = ops.get(off + 4)
        require(ins and add == -4 and name and body[off:off+4] == bytes(4), "field")
        require(not occupied.intersection(range(off, off+4)), "overlap")
        occupied.update(range(off, off+4))
        if kind == 4:
            require(ins.bytes[0] == 0xe8 and ins.size == 5, "direct call")
        else:
            require(ins.size - ins.disp_offset == 4 and not ins.imm_size and ins.address + ins.disp_offset == off and
                    any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                        for op in ins.operands), "RIP operand")
        pc = START + off + 4
        dst = pc + int.from_bytes(native[off:off+4], "little", signed=True)
        if kind == 4:
            require(dst in target.fdes or (dst == 0x63f0a50 and name == "_Unwind_Resume"), "callee")
        elif kind == 9:
            require(dst in SLOTS and SLOTS[dst][0] in name and target.slots.get(dst) == SLOTS[dst][1],
                    "indirect call")
        else:
            require(dst in CONSTANTS, "constant")
            section = target.secs[".rodata"]
            at = section["offset"] + dst - section["address"]
            literal = bytes.fromhex(CONSTANTS[dst])
            require(target.data[at:at+len(literal)] == literal, "constant bytes")
        destinations.append(dst)
        out[off:off+4] = (dst - pc).to_bytes(4, "little", signed=True)
    require(fields[0][0] == 0x41 and destinations[0] == 0x2dd0650, "round split")
    require(out == native, "outside compiler fields")
    return dict(start=START, end=START+SIZE, target_sha256=uc.SHA256, fields=fields,
                destinations=destinations, control=control, unwind=frame,
                source_sha256=sha256(body).hexdigest(), placed_sha256=sha256(out).hexdigest()), bytes(out)


EXPECTED_CANDIDATE_JSON_EXACT = {'schema_version': 1, 'windows': [{'boundary_basis': 'Complete node #115 FDE and Rust tracker::prune STT_FUNC', 'component': 'l1-shared', 'end': 42656342, 'evidence': 'research/work-items/RE-001-i3914-round-prune-115/records.json', 'id': 'node115-i3914-round-prune-28ad910', 'label': 'Prune vote rounds below the cutoff and return removed rounds (0x28ad910)', 'source': {'body_sha256': 'c07051e6119e52faced034459c73c681f4fce485f641d71c119fc40a6225e835', 'encoding': 'binary', 'length': 2374, 'offset': 0, 'path': 'research/work-items/RE-001-i3914-round-prune-115/placed.bin'}, 'source_kind': 'Rust 1.95.0 round prune on 96-byte rows, 35 measured relocation placements', 'start': 42653968, 'target': 'node115', 'target_body_sha256': 'c07051e6119e52faced034459c73c681f4fce485f641d71c119fc40a6225e835'}]}

def candidate_json_exact_mismatch(value):
    return None if value == EXPECTED_CANDIDATE_JSON_EXACT else 'candidate.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if candidate_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'candidate.json'))):
        raise AssertionError('candidate.json exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        import build
        inputs = build.rebuild(ROOT)
    else:
        record = json.loads((HERE / "records.json").read_bytes())
        inputs = (HERE / "prune.bin").read_bytes(), record["fields"], record["unwind"], record["control"]
    result, placed = compare(uc.load_target(), *inputs)
    require(inputs[0] == (HERE / "prune.bin").read_bytes(), "compiler output")
    require(placed == (HERE / "placed.bin").read_bytes(), "placed output")
    require(result == json.loads((HERE / "records.json").read_bytes()), "records")
    print("2374/2374 after measured placement, 35 fields, matching unwind")


if __name__ == "__main__":
    main()
