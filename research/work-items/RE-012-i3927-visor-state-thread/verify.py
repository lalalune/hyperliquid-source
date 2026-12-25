"""RE-012 #3927. Who writes visor_abci_state.json in #115, when, and from where."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import x86_115 as x

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ME = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
SPAWN, SPAWN_SLOT = 0x15d63c0, 0x64e1750
THREAD, VTABLE = 0x5a39630, 0x64b8b18
# Poller, gossip listener, save thread and block thread launches.
POLLERS = [(0x2aeaef0, 0x2aed23e, 0x2aed348, 0x2aee360), (0x2cb6500, 0x2cb885e, 0x2cb8968, 0x2cb9890)]
WRAPPER = 0x5942b40
NAME = 0x64b7f70
# The callers of the wrapper outside the thread, with the Location that they pass.
WRITERS = {0x59ec380:("node/src/node.rs", 659, 50), 0x5a08250:("l1/src/abci/engine.rs", 316, 46),
           0x5443a82:("node/src/node.rs", 659, 50), 0x5a08ab0:("l1/src/abci/engine.rs", 316, 46)}


def check(ok, what):
    if not ok:
        raise ValueError(what)


class Target:
    def __init__(self, img, patch=None):
        self.img, self.patch, self.relative = img, patch or {}, img.relative()

    def raw(self, pc, n):
        at = self.img.offset(pc)
        out = bytearray(self.img.blob[at:at+n])
        for where, value in self.patch.items():
            if pc <= where < pc+n:
                out[where-pc] = value
        return bytes(out)

    def body(self, pc):
        lo, hi = self.img.exact_fde(pc)
        return list(ME.disasm(self.raw(lo, hi-lo), lo))

    def rip(self, i):
        """The address that a rip-relative operand names."""
        return i.address+i.size+struct.unpack("<i", i.bytes[-4:])[0]

    def before(self, code, pc, count=14):
        at = [i.address for i in code].index(pc)
        return code[max(0, at-count):at+1]

    def text(self, slot):
        """The str of a `&str` static."""
        return self.raw(self.relative[slot], struct.unpack("<Q", self.raw(slot+8, 8))[0]).decode()

    def location(self, at):
        name = self.raw(self.relative[at], struct.unpack("<Q", self.raw(at+8, 8))[0]).decode()
        return name.split("/code_Mainnet/")[-1], *struct.unpack("<II", self.raw(at+16, 8))


def observe(t):
    out = {}
    launches = []
    for poller, listener, save, blocks in POLLERS:
        code = {i.address:i for i in t.body(poller)}
        order = sorted(code)
        check(listener < save < blocks, "launch order")
        near = t.before([code[pc] for pc in order], save, 6)
        check(near[-1].mnemonic == "call" and t.rip(near[-1]) == SPAWN_SLOT
              and t.relative[SPAWN_SLOT] == SPAWN, "thread_spawn_forever")
        leas = {i.op_str.split(",")[0]:t.rip(i) for i in near if i.mnemonic == "lea" and "rip" in i.op_str}
        size = [int(i.op_str.split(", ")[1], 16) for i in near if i.op_str.startswith("esi, 0x")]
        name = t.raw(leas["rdi"], size[0]).decode()
        check(leas["rcx"] == VTABLE and t.relative[VTABLE+0x18] == THREAD, "closure")
        launches.append(dict(poller=hex(poller), call=hex(save), name=name))
    out["launches"] = launches

    code = t.body(THREAD)
    events = []
    for i in code:
        if i.mnemonic == "call" and i.op_str.startswith("0x"):
            events.append(int(i.op_str, 16))
        elif i.op_str.startswith("r14d, "):
            events.append(f"seconds {i.op_str.split(', ')[1]}")
        elif i.mnemonic == "lea" and "rcx, [rip" in i.op_str and t.rip(i) in t.relative:
            at = t.rip(i)
            if at+8 not in t.relative:  # A Location, not a vtable.
                try:
                    events.append(t.location(at))
                except (KeyError, ValueError, UnicodeDecodeError):
                    pass
    state, path, data, line = 0x5648400, 0x5942870, 0x50de010, 0x4e3fe00
    order = [e for e in events if e in (state, path, data, line) or isinstance(e, str)]
    check(order == [state, path, data, line, "seconds 5"], f"loop {order}")
    first = next(i for i in code if i.mnemonic == "je" and int(i.op_str, 16) < i.address)
    check(int(first.op_str, 16) == 0x5a396b0, "back edge to the read")
    out["loop"] = [hex(e) if isinstance(e, int) else e for e in order]
    out["loop_location"] = [e for e in events if isinstance(e, tuple)]
    check(out["loop_location"] == [("node/src/node.rs", 914, 42)], f"unwrap {out['loop_location']}")

    writers = []
    for call, expected in WRITERS.items():
        near = t.before(t.body(t.img.fde(call)[0]), call, 45)
        check(near[-1].op_str == hex(WRAPPER), "wrapper")
        leas = {i.op_str.split(",")[0]:t.rip(i) for i in near if i.mnemonic == "lea" and "rip" in i.op_str}
        check(t.text(leas["rdi"]) == "visor_abci_state", "name")
        check(t.location(leas["rdx"]) == expected, f"location {t.location(leas['rdx'])}")
        writers.append(dict(call=hex(call), function=hex(t.img.fde(call)[0]), location=expected))
    guard = {i.address:f"{i.mnemonic} {i.op_str}" for i in t.body(0x59ec200)}
    check(guard[0x59ec2c7] == "cmp byte ptr [rsp + 0x3b8], 0" and guard[0x59ec2cf] == "je 0x59ec389", "guard")
    out["writers"] = writers
    return out


CONTROLS = {
    0x2aed341:(0x1a, 0x19),  # length of the thread name
    0x5a39722:(5, 6),        # seconds
    0x5a3971c:(None, 0),     # the call of the line writer
    0x59ec2cf+1:(0x84, 0x85),
    0x5a08251:(None, 0),     # the call of the wrapper
}


def main():
    img = x.load_image(ROOT/"artifacts/node/115/hl-node", TARGET)
    clean = observe(Target(img))
    controls = []
    for at, (old, new) in CONTROLS.items():
        have = Target(img).raw(at, 1)[0]
        check(have == (have if old is None else old) and have != new, f"control {at:#x}")
        try:
            check(observe(Target(img, {at:new})) == clean, "other result")
        except (ValueError, KeyError, IndexError) as error:
            controls.append(dict(va=hex(at), old=have, new=new, refused=str(error)))
    check(len(controls) == len(CONTROLS), "insensitive control")
    record = json.dumps(dict(target=TARGET, **clean, controls=controls), indent=1)+"\n"
    path = HERE/"records.json"
    if "--save" in sys.argv:
        path.write_text(record)
    check(path.read_text() == record, "records differ")
    print(len(clean["launches"]), "launches,", len(clean["writers"]), "other writers,",
          "loop", " ".join(clean["loop"]))
    print(len(controls), "of", len(CONTROLS), "byte patches refused")


if __name__ == "__main__":
    main()
