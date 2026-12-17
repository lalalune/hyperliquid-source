"""Static #115 instruction replay with deterministic child replies only."""
import struct

from verify import model, require
from action_wire_signing_digest_115 import ACT, OUT, RDI, RSI, RDX, RCX

DISPATCH, TABLE, AGENT = 0x36c2050, 0x79a9f0, 0x36aadf0
SUFFIX, SIG = ACT + 0x300, ACT + 0x600


def arms(img, rows):
    require(img.exact_fde(DISPATCH) == (DISPATCH, 0x36c2f99), "standalone FDE")
    img.exact_fde(AGENT)
    entries = struct.unpack_from("<92i", img.blob, img.offset(TABLE))
    children = {}
    for i, (delta, row) in enumerate(zip(entries, rows)):
        addr = TABLE + delta
        require(addr == int(row["standalone_va"], 16), "standalone arm")
        if row["standalone"] == "Agent":
            require(addr == 0x36c2085, "agent entry")
        elif i == 81:
            require(addr == 0x36c28a6, "nonce guard")
        else:
            call = addr + 0x15
            pos = img.offset(call)
            require(img.blob[pos:pos+2] == b"\xff\x15", "typed indirect call")
            slot = call + 6 + struct.unpack_from("<i", img.blob, pos+2)[0]
            child = img.relative()[slot]
            img.exact_fde(child)
            children[i] = (call, slot, child)
    require(sorted(slot for _, slot, _ in children.values()) ==
            list(range(0x64e8d68, 0x64e8e09, 8)), "21 GOT slots")
    require(len({v[2] for v in children.values()}) == 21, "distinct child FDEs")
    return children


def replay(img, children):
    machine = model.Machine(img)
    mem = machine.memory
    output = []
    cases = [(i, 134+i, 0, 0) for i in range(92)] + [(20, v, 0, 0) for v in range(134)]
    last = (1 << 64) - 1
    cases.extend((81, 215, a, b) for a, b in [
        (last, last), (0, last), (last, 0), (0, 1 << 63), (1 << 63, 0), (0, 1), (1, 0)])
    for index, tag, expected, embedded in cases:
        error = bytes(range(index, index+110))
        for mode in range(7):
            calls = []

            def respond(cpu, typed):
                r = cpu.regs
                require((r[RSI], r[RDX], r[RCX], r[8]) ==
                        (ACT + (8 if typed else 0), 3, SUFFIX, SIG), "child arguments")
                calls.append("typed" if typed else "agent")
                if typed and mode in (3, 4) or not typed and mode in (5, 6):
                    result = struct.pack("<H", 0 if mode in (3, 5) else 417) + error
                elif typed:
                    result = struct.pack("<HB", 418, mode < 2) + bytes([0 if mode == 0 else 7])*20
                else:
                    result = struct.pack("<H", 418) + bytes([9])*20
                mem.put_bytes(r[RDI], result)

            mem.reset(0)
            mem.write(ACT, 8, tag)
            mem.write(ACT+0x98, 8, embedded)
            mem.write(SUFFIX+0x10, 8, expected)
            mem.put_bytes(OUT, b"\xa5" * 112)
            machine.slots = {}
            if index in children:
                _, slot, child = children[index]
                mem.statics[slot] = child
                machine.slots[child] = lambda cpu: respond(cpu, True)
            machine.calls[AGENT] = lambda cpu: respond(cpu, False)
            machine.run(DISPATCH, {RDI: OUT, RSI: ACT, RDX: 3, RCX: SUFFIX, 8: SIG})
            status = mem.read(OUT, 2)
            if expected != embedded:
                require(not calls and status == 96 and mem.read(OUT+2, 1) == 0 and
                        mem.bytes_at(OUT+3, 109) == b"\xa5"*109, "nonce rejection")
            elif index in children:
                require(calls == (["typed", "agent"] if mode in (2, 5, 6) else ["typed"]), "check")
            else:
                require(calls == ["agent"], "direct")
            size = {0: 110, 96: 1, 417: 110, 418: 20}[status]
            payload = mem.bytes_at(OUT+2, size)
            output.append(f"{index} {mode} {calls.count('typed')} {calls.count('agent')} "
                          f"{status} {payload.hex()}\n")
    return "".join(output).encode()
