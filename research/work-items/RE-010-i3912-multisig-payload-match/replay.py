"""Compare child arguments, return values and call counts with #115 static replay."""
import csv
import struct
import sys
from generate import HERE, ROOT

sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model
from action_wire_signing_digest_115 import ACT, OUT, RDI, RSI, RDX, RCX, RSP

DISPATCH, FINISH, AGENT = 0x36c3180, 0x3703e90, 0x421bb70
TABLE = 0x79b120
A, B, SUFFIX, SIG = ACT+0x500, ACT+0x514, ACT+0x300, ACT+0x600


def require(cond, label):
    if not cond:
        raise ValueError(label)


def arms(img):
    path = HERE.parent / "action-wire-variant-methods-115/arms.tsv"
    with path.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require([int(r["index"]) for r in rows] == list(range(92)), "indices")
    entries = struct.unpack_from("<92i", img.blob, img.offset(TABLE))
    for delta, row in zip(entries, rows):
        require(TABLE + delta == int(row["target_va"], 16), "table arm")
        if row["call_site_va"]:
            slot = int(row["got_slot_va"], 16)
            child = int(row["relative_relocation_addend_va"], 16)
            require(img.relative()[slot] == child, "GOT destination")
            img.exact_fde(child)
    img.exact_fde(AGENT)
    return rows


def replay(img, rows):
    machine = model.Machine(img)
    machine.real = {FINISH}
    mem = machine.memory
    output = []
    for index, tag in [(i, 0x86+i) for i in range(92)] + [(20, v) for v in range(134)]:
        row = rows[index]
        error = bytes(range(index, index+110))
        for mode in range(7):
            calls = []

            def typed(cpu):
                r = cpu.regs
                require((r[RSI], r[RDX], r[RCX], r[8], r[9], mem.read(r[RSP], 8)) ==
                        (ACT+8, 3, A, B, SUFFIX, SIG), "typed arguments")
                calls.append("typed")
                if mode in (3, 4):
                    result = struct.pack("<H", 0 if mode == 3 else 417) + error
                else:
                    result = struct.pack("<HB", 418, mode < 2) + bytes([0 if mode == 0 else 7])*20
                mem.put_bytes(r[RDI], result)

            def agent(cpu):
                r = cpu.regs
                require((r[RDX], r[RCX], r[8]) == (3, SUFFIX, SIG), "agent arguments")
                require(mem.bytes_at(r[RSI], 48) == bytes([21])*20 + bytes([41])*20
                        + struct.pack("<Q", ACT), "address pair and action")
                calls.append("agent")
                if mode in (5, 6):
                    result = struct.pack("<H", 0 if mode == 5 else 417) + error
                else:
                    result = struct.pack("<H", 418) + bytes([9])*20
                mem.put_bytes(r[RDI], result)

            mem.reset(0)
            mem.write(ACT, 8, tag)
            mem.put_bytes(A, bytes([21])*20 + bytes([41])*20)
            mem.put_bytes(SUFFIX, bytes([12])*45)
            machine.slots = {}
            if row["got_slot_va"]:
                slot = int(row["got_slot_va"], 16)
                child = img.relative()[slot]
                mem.statics[slot] = child
                machine.slots[child] = typed
            machine.calls[AGENT] = agent
            machine.run(DISPATCH, {RDI: OUT, RSI: ACT, RDX: 3, RCX: A, 8: B, 9: SUFFIX}, (SIG,))
            status = mem.read(OUT, 2)
            payload = mem.bytes_at(OUT+2, 20 if status == 418 else 110)
            require(calls in (["agent"], ["typed"], ["typed", "agent"]), "call order")
            output.append(f"{index} {mode} {calls.count('typed')} {calls.count('agent')} "
                          f"{status} {payload.hex()}\n")
    return "".join(output).encode()
