"""Replay both sides of the Agent mismatch with synthetic helper outcomes."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.with_name("RE-010-node115-action-struct-hash")
sys.path.insert(0, str(PRIOR))
from compare_hashes import AGENT_HASH as START, model as m, read, resume, symbol, decode_lsda, require

# Output stub names, Rust symbol fragments, and #115 call destinations.
GOT = {
    0x64df480: ("alloc", "_rjem_malloc", 0x6355830),
    0x64e0130: ("type", "9type_hash", 0x14cef90),
    0x64df4a0: ("free", "_rjem_sdallocx", 0x635de30),
    0x64df508: ("copy", "memcpy", None),
    0x64e0138: ("field", "18encode_eip712_type", 0x169f9c0),
    0x64e0140: ("encode", "encoder6encode", 0x169e350),
    0x64e0148: ("update", "Hasher$GT$6update", 0x5cda910),
    0x64e0150: ("final", "Hasher$GT$8finalize", 0x5cdad40),
    0x64df490: ("oom", "handle_alloc_error", 0x141e251),
    0x64df498: ("fail", "12handle_error", 0x141e264),
    0x64df4c0: ("abort", "panic_in_cleanup", 0x1680cab),
}
DIRECT = {
    0x1538a50: ("element", "48drop_in_place"),
    0x14c5020: ("local", "48drop_in_place"),
    0x14c5390: ("vector", "71drop_in_place"),
    0x63f0a50: ("resume", "_Unwind_Resume"),
}
N = 1068
TOKENS, TEXT, FIXED, ABI = (m.STR_AREA+i*512 for i in range(1, 5))
CONNECTION = bytes(range(32))
TYPE = m.keccak256(b"Agent(string source,bytes32 connectionId)")
ERROR = bytes(range(24))
EXCEPTION = 0x77778888


def inputs():
    image = m.load_image()
    raw = (PRIOR/"negative.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() ==
            "5d45c9e8095395ba4b63568c2fd928c8fddcd795ed67c29153cbae47fccbf49a", "prior build")
    doc = json.loads(raw)
    a = doc["standard"]["agent"]
    require(doc["target_sha256"] == m.SHA256 and a["start"] == START, "target")
    _, fdes = m.eh_frame_records(image.blob, image.sections)
    fde, = [f for f in fdes if f["start"] == START]
    require(fde["end"] == START+N and fde["lsda"] == a["lsda_address"], "FDE")
    require(read(image, START, N).hex() == a["target_hex"] and
            read(image, fde["lsda"], 104).hex() == a["target_lsda"], "captured bytes")
    resume(image)
    for slot, (_, _, va) in GOT.items():
        if va is None:
            require(m.glob_dat_names(image)[slot] == "memcpy", "copy import")
        else:
            require(image.relative()[slot] == va, "GOT relocation")
    return image, a


def calls(a, side, code):
    """Read node operands and Rust object references separately, without placement."""
    fields = {r["offset"]: r for r in a["relocations"]}
    result = {}
    pc = 0
    while pc < len(code):
        row = m.decode(lambda pos, n: code[pos:pos+n], pc)
        pc = row.next
        if row.op not in ("call", "calli"):
            continue
        indirect = row.op == "calli"
        if side == "target":
            target = START+pc+struct.unpack_from("<i", code, pc-4)[0]
            name = (GOT if indirect else DIRECT)[target][0]
        else:
            field = fields.pop(pc-4)
            require(field["kind"] == (9 if indirect else 4) and field["addend"] == -4,
                    "Rust call reference")
            if indirect:
                name, = [n for n, part, _ in GOT.values() if part in symbol(field)]
            elif "48drop_in_place" in symbol(field):
                name = "local" if field["section"] else "element"
            else:
                name, = [n for n, part in DIRECT.values() if part in symbol(field)]
        result[row.va] = name
    require(pc == len(code) == N and (side == "target" or not fields), "function extent")
    return result


class Terminal(Exception):
    pass


class Trace(m.Machine):
    def __init__(self, image, record, side):
        super().__init__(image)
        self.code = bytes.fromhex(record[side+"_hex"])
        self.edges = calls(record, side, self.code)
        table = bytes.fromhex(record[side+"_lsda"])
        ptr = record["lsda_address"]
        self.sites = decode_lsda(table, ptr, ptr)["call_sites"]
        require(self.sites == record[side+"_sites"], "exception table")
        self.visited = set()
        self.landings = set()

    def read_code(self, va, count):
        require(START <= va < START+N, "outside Agent")
        return self.code[va-START:va-START+count]

    def step(self, row):
        if row.op not in ("call", "calli"):
            return super().step(row)
        off = row.va - START
        self.visited.add(off)
        name = self.edges[off]
        dst, src, n = (self.regs[i] for i in (m.RDI, m.RSI, m.RDX))
        mem = self.memory
        if name == "field":
            name = {6: "string", 1: "fixed"}[mem.read(src, 1)]
            data = self.text if name == "string" else CONNECTION
            ptr = FIXED if name == "fixed" else (TEXT if data else 1)
            self.check_vec(src+8, ptr, data)
        if name in ("element", "local"):
            index = (dst-TOKENS)//40 if name == "element" else (dst-self.regs[m.RSP]-8)//40
            require(0 <= index < 3 and self.check_token(dst, index), "drop argument")
            name += str(index)
        if name == "vector":
            require(mem.bytes_at(dst, 24) == struct.pack("<3Q", 3, TOKENS, 3), "token vector")
            self.check_tokens(TOKENS)
        if name == "free":
            require(n == 0, "free flags")
            name = {(ABI, 96): "free-abi", (TOKENS, 120): "free-tokens"}[dst, src]
        if name == "fail":
            require((dst, src) == (1, self.fail_size), "failed allocation layout")
        if name == "update":
            require((src, n) == (ABI, 96) and mem.bytes_at(src, n) == self.preimage, "preimage")
        if name == "encode":
            require((src, n) == (TOKENS, 3), "encoder slice")
            self.check_tokens(src)

        if self.throws and self.throws[0] == name:
            self.throws.pop(0)
            pos = row.next-START-1
            site, = [s for s in self.sites if 0 <= pos-s["start_offset"] < s["byte_length"]]
            pad = int(site["landing_pad"], 16)
            require(pad and site["action"] == int(self.unwinding), "landing pad action")
            self.landings.add((off, pad))
            self.events.append("throw-"+name)
            self.regs[m.RAX] = EXCEPTION + int(self.unwinding)
            self.unwinding = True
            return START+pad

        self.events.append(name)
        if name in ("resume", "abort", "oom"):
            if name == "resume":
                require(dst == EXCEPTION, "lost original exception")
            if name == "oom":
                require((dst, src) == (8, 120), "token allocation layout")
            raise Terminal
        if name == "alloc":
            ptr = {120: TOKENS, len(self.text): TEXT, 32: FIXED}[dst]
            self.regs[m.RAX] = 0 if dst == self.fail_size else ptr
        elif name == "copy":
            mem.copy(dst, src, n)
            self.regs[m.RAX] = dst
        elif name == "type":
            mem.put_bytes(dst, b"\1"+bytes(7)+ERROR if self.type_error else b"\0"+TYPE)
        elif name in ("string", "fixed"):
            mem.put_bytes(dst, struct.pack("<Q", 4)+self.words[1 if name == "string" else 2][::-1])
        elif name == "encode":
            mem.put_bytes(ABI, self.preimage)
            mem.put_bytes(dst, struct.pack("<3Q", 96, ABI, 96))
        elif name == "final":
            require(n == 32, "hash output extent")
            mem.put_bytes(src, m.keccak256(self.preimage))
        elif name not in ("element0", "element1", "element2", "local0", "local1", "vector",
                          "free-abi", "free-tokens", "update"):
            raise ValueError(name)
        self.stub(lambda cpu: None)
        return row.next

    def check_vec(self, addr, ptr, data):
        n = len(data)
        require(self.memory.bytes_at(addr, 24) == struct.pack("<3Q", n, ptr, n), "vector")
        if n:
            require(self.memory.bytes_at(ptr, n) == data, "vector data")

    def check_token(self, addr, index):
        return (self.memory.read(addr, 1) == 4 and
                self.memory.bytes_at(addr+8, 32) == self.words[index][::-1])

    def check_tokens(self, addr):
        require(all(self.check_token(addr+i*40, i) for i in range(3)), "token order")

    def case(self, text, throws=(), fail_size=0, type_error=False):
        self.text, self.throws, self.fail_size = text, list(throws), fail_size
        self.events, self.unwinding, self.type_error = [], False, type_error
        self.words = [TYPE, m.keccak256(text), CONNECTION]
        self.preimage = b"".join(self.words)
        mem = self.memory
        mem.reset(4096)
        mem.put_bytes(m.STR_AREA, text)
        mem.put_bytes(m.ACT, struct.pack("<3Q", len(text), m.STR_AREA, len(text))+CONNECTION)
        try:
            result = self.run(START, {m.RDI: m.OUT, m.RSI: m.ACT})
        except Terminal:
            require(not self.throws and (throws or fail_size == 120), "unexpected stop")
        else:
            require(not throws and not fail_size and result == m.OUT, "return")
        if type_error:
            require(mem.read(m.OUT, 1) == 1 and mem.bytes_at(m.OUT+8, 24) == ERROR, "type error")
        elif (not throws and not fail_size) or (throws and throws[0].startswith("element")):
            require(mem.bytes_at(m.OUT, 33) == b"\0"+m.keccak256(self.preimage), "hash output")
        else:
            require(mem.bytes_at(m.OUT, 33) == bytes([m.STACK_MARK])*33, "early output")
        return self.events


# Cleanup after a first failure, in the expected order.
CLEANUP = {
    "type": ["free-tokens"],
    "string": ["local0", "free-tokens"],
    "fixed": ["local1", "local0", "free-tokens"],
    "encode": ["vector"],
    "update": ["free-abi", "vector"],
    "final": ["free-abi", "vector"],
    "element0": ["element1", "element2", "free-tokens"],
    "element1": ["element2", "free-tokens"],
    "element2": ["free-tokens"],
}


def replay(cpu):
    result = {}
    for label, text in (("a", b"a"), ("b", b"b"), ("empty", b""),
                        ("utf8", "é".encode()), ("zeros-257", bytes(257))):
        events = cpu.case(text)
        expected = ["alloc", "type"] + (["alloc", "copy"] if text else [])
        expected += ["string", "alloc", "fixed", "encode", "update", "copy", "final",
                     "free-abi", "element0", "element1", "element2", "free-tokens"]
        require(events == expected, "success")
        result["source-"+label] = events
    result["type-error"] = cpu.case(b"a", type_error=True)
    require(result["type-error"] == ["alloc", "type", "free-tokens"], "type error cleanup")
    result["oom"] = cpu.case(b"a", fail_size=120)
    require(result["oom"] == ["alloc", "oom"], "token storage failure")
    for stage, tail in CLEANUP.items():
        sizes = {"string": (0, 1), "fixed": (0, 32)}
        for size in sizes.get(stage, (0,)):
            first = "fail" if size else stage
            key = "oom-"+stage if size else stage
            events = cpu.case(b"a", [first], size)
            start = events.index("throw-"+first)
            require(events[start+1:] == tail+["resume"], ("first failure", key, events))
            result[key] = events
            for i, second in enumerate(tail):
                if second.startswith("free-"):
                    continue
                events = cpu.case(b"a", [first, second], size)
                require(events == result[key][:start+1+i]+["throw-"+second, "abort"],
                        ("second failure", key, second, events))
                result[key+"+"+second] = events
    require(cpu.visited == cpu.edges.keys(), "untested call")
    pads = {int(s["landing_pad"], 16) for s in cpu.sites} - {0}
    require({pad for _, pad in cpu.landings} == pads, "untested landing pad")
    return result


def controls(cpu):
    # Reroute to a different, valid pad for the same function.
    by_call = dict(cpu.landings)
    for site, other, stage in [(0x195, 0x13b, "fixed"), (0x2ec, 0x218, "final"),
                               (0x361, 0x33, "element0")]:
        row, = [r for r in cpu.sites if r["start_offset"] <= site < r["start_offset"]+r["byte_length"]]
        saved = row["landing_pad"]
        row["landing_pad"] = hex(by_call[other])
        events = cpu.case(b"a", [stage])
        row["landing_pad"] = saved
        require(events[events.index("throw-"+stage)+1:] != CLEANUP[stage]+["resume"],
                "accepted skipped cleanup")
    # Corrupt the saved exception passed to each resume instruction.
    count = 0
    for site, name in cpu.edges.items():
        if name != "resume":
            continue
        require(cpu.code[site-3:site] == bytes.fromhex("4c89f7"), "resume argument")
        original = cpu.code
        cpu.code = original[:site-1]+b"\xff"+original[site:]
        cpu.cache.clear()
        try:
            cpu.case(b"a", ["encode" if site == 0x3cc else "type"])
        except ValueError as exc:
            require(str(exc) == "lost original exception", str(exc))
            count += 1
        else:
            raise ValueError("accepted changed exception")
        finally:
            cpu.code = original
            cpu.cache.clear()
    return count


def main():
    image, record = inputs()
    print("Linux x86-64 #115", m.SHA256)
    traces = []
    for side, resumes in (("target", 2), ("source", 1)):
        cpu = Trace(image, record, side)
        traces.append(replay(cpu))
        print(side, len(cpu.visited), "calls,", len(cpu.sites), "LSDA ranges,",
              len(cpu.landings), "call-to-pad edges")
        for off, pad in sorted(cpu.landings):
            print(f"  +{off:#x} {cpu.edges[off]} -> +{pad:#x}")
        require(controls(cpu) == resumes, "resume controls")
        print("Rejected 3 skipped cleanups and", resumes, "changed resume arguments")
    require(len(traces[0]) == 30 and traces[0] == traces[1], "helper order")
    for key, events in traces[0].items():
        print(key, *events)
    print(len(traces[0]), "paired traces, 53 non-relocation differences still open")


if __name__ == "__main__":
    main()
