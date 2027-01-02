"""Reproduce synthetic #115 vectors with the repository's offline x86 subset model."""
import csv
import hashlib
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model

PRIOR = HERE.parent / "action-wire-signing-digest-115"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACT, OUT, STR = model.ACT, model.OUT, model.STR_AREA
RDI, RSI, RDX, RCX = model.RDI, model.RSI, model.RDX, model.RCX
CHAIN_ID = bytes(range(1, 33))
NONCE = 0x0123456789abcdef
DATA = bytes.fromhex("0001ff8042")
AGENT = 0x46e1cb0
ENVELOPE = 0x3bcae80
DISPATCH = 0x2bce570


def rows(path):
    with path.open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def layouts():
    specs = {}
    for r in rows(PRIOR / "actions.tsv"):
        multi = "outerSigner" in r["encode_type"]
        specs[r["action"], multi] = (int(r["wrapper"], 16), int(r["cid_offset"], 16), {})
    by_va = {va: fields for va, _, fields in specs.values()}
    for row in rows(PRIOR / "layouts.tsv"):
        if row["status"] == "ok":
            fields = by_va[int(row["wrapper"], 16)]
            fields[row["field"]] = (row["type_kind"].split("/")[0], int(row["record_offset"], 16))
    for multi in (False, True):
        fields = dict(hyperliquidChain=("string", 0xdd if multi else 0xb5))
        if multi:
            fields.update(payloadMultiSigUser=("address", 0xb0), outerSigner=("address", 0xc4))
        fields.update(token=("string", 0), amount=("string", 24), sourceDex=("string", 48),
                      destinationRecipient=("string", 72), addressEncoding=("string", 0xdc if multi else 0xb4),
                      destinationChainId=("uint32", 0xd8 if multi else 0xb0), gasLimit=("uint64", 0xa0),
                      data=("bytes", 0x60), nonce=("uint64", 0xa8))
        specs["SendToEvmWithData", multi] = (0x4433f90 if multi else 0x4434d70, 0x80, fields)
    require(len(specs) == 40, "incomplete wrapper inventory")
    return specs


def record(cid, fields, case):
    buf = bytearray(512)
    buf[cid:cid + 32] = CHAIN_ID
    strings = []
    selectors = {"hyperliquidChain": case % 4, "choice": case % 3, "category": case % 4,
                 "abstraction": case % 5, "addressEncoding": case % 2}
    for name, (kind, pos) in fields.items():
        if name in selectors:
            buf[pos] = selectors[name]
        elif kind == "string":
            if name == "agentName" and case == 0:
                struct.pack_into("<Q", buf, pos, 1 << 63)
                continue
            value = (name + "-π").encode()
            ptr = STR + len(strings) * 64
            strings.append((ptr, value))
            struct.pack_into("<3Q", buf, pos, len(value), ptr, len(value))
        elif kind == "address":
            start = {"payloadMultiSigUser": 21, "outerSigner": 41}.get(name, 1)
            buf[pos:pos + 20] = bytes(range(start, start + 20))
        elif kind == "bytes":
            value = DATA if case else b""
            strings.append((STR + 512, value))
            struct.pack_into("<4Q", buf, pos, 0x6403fc0, STR + 512, len(value), 0)
        elif kind == "bytes32":
            buf[pos:pos + 32] = bytes(range(32))
        elif kind == "uint64":
            struct.pack_into("<Q", buf, pos, {"wei": 65536, "gasLimit": 255}.get(name, NONCE))
        elif kind == "uint32":
            struct.pack_into("<I", buf, pos, 0xfedcba98)
        elif kind == "bool":
            buf[pos] = case % 2
        else:
            raise ValueError(kind)
    return buf, strings


class Oracle:
    def __init__(self, image):
        self.rig = model.Rig(image)
        self.rig.m.step_limit = 2000000
        # Model an initialized CPU flag cache selecting the scalar hex loop.
        require(image.relative()[0x64dfa60] == 0x6500098, "feature cache")
        self.rig.m.memory.statics[0x6500098] = 1

    def evaluate(self, operation):
        rig = self.rig
        for _ in range(160):
            rig.reset()
            try:
                return operation(rig.m, rig.m.memory)
            except model.Halt as exc:
                found = re.search(r"(?:unmodelled call to|unmodelled indirect call at 0x[0-9a-f]+ target) (0x[0-9a-f]+)", str(exc))
                if not found:
                    raise
                target = int(found[1], 16)
                rig.image.exact_fde(target)
                rig.real_extra.add(target)
                rig.set_mode(rig.fast)
        raise ValueError("callee discovery did not converge")

    def wire(self, index, buf, strings, named, human):
        def run(machine, mem):
            mem.put_bytes(ACT, struct.pack("<Q", 0x86 + index) + buf)
            for ptr, data in strings:
                mem.put_bytes(ptr, data)
            ser, vec, output = ACT + 0x500, ACT + 0x600, model.HEAP_BASE + 0x200000
            mem.put_bytes(ser, struct.pack("<Q4B", vec, 0, 0, human, named))
            mem.put_bytes(vec, struct.pack("<3Q", 0x40000, output, 0))
            machine.run(DISPATCH, {RDI: OUT, RSI: ACT, RDX: ser})
            require(mem.read(OUT, 8) == 0x8000000000000004, "wire return")
            return mem.bytes_at(output, mem.read(vec + 16, 8)).hex()
        return self.evaluate(run)

    def wrapper(self, va, buf, strings):
        def run(machine, mem):
            mem.put_bytes(ACT, buf)
            for ptr, data in strings:
                mem.put_bytes(ptr, data)
            machine.run(va, {RDI: OUT, RSI: ACT})
            require(mem.read(OUT, 1) == 0, "digest return")
            return mem.bytes_at(OUT + 1, 32).hex()
        return self.evaluate(run)

    def dispatch(self, index, buf, strings, chain, multi, flags):
        # Vary the four outer constraints independently. Model only the
        # recovery boundary, and require that the caller forwards the signature.
        def run(machine, mem):
            seen = []

            def recovery(cpu):
                require(cpu.regs[RSI] == ACT + 0x600, "signature forwarding")
                seen.append(mem.bytes_at(cpu.regs[RDX], 32).hex())
                mem.put_bytes(cpu.regs[RDI], bytes([int(flags == 16)]) + bytes(range(1, 21)))

            machine.slots[0x1536a90] = recovery
            mem.put_bytes(ACT, struct.pack("<Q", 0x86 + index) + buf)
            for ptr, data in strings:
                mem.put_bytes(ptr, data)
            suffix = struct.pack("<3QB20s", bool(flags & 8), 123, NONCE + bool(flags & 4),
                                 bool(flags & 2), bytes([3]) * 20)
            mem.put_bytes(ACT + 0x300, suffix)
            mem.put_bytes(ACT + 0x500, bytes(range(21, 61)))
            mem.put_bytes(ACT + 0x600, bytes(65))
            args = {RDI: OUT, RSI: ACT, RDX: chain ^ (flags & 1), RCX: ACT + 0x300, 8: ACT + 0x600}
            stack = ()
            if multi:
                args.update({RCX: ACT + 0x500, 8: ACT + 0x514, 9: ACT + 0x300})
                stack = (ACT + 0x600,)
            machine.run(0x36c3180 if multi else 0x36c2050, args, stack)
            status = mem.read(OUT, 2)
            if status == 0x1a2:
                require(mem.bytes_at(OUT + 2, 20) == bytes(range(1, 21)), "address projection")
            return status, seen
        return self.evaluate(run)

    def noop(self, selector, vault, expiry):
        def run(machine, mem):
            mem.put_bytes(ACT, struct.pack("<Q", 0x86))
            mem.put_bytes(ACT + 512, struct.pack("<3QB20s", expiry, 999, 42, vault, b"\x22"*20))
            machine.run(0x36aa9a0, {RDI: OUT, RSI: ACT, RDX: selector, RCX: ACT + 512})
            inner = mem.bytes_at(OUT + 24, 32)
            require(mem.read(OUT + 56, 32) == 1337, "Agent domain ID")
            source = mem.bytes_at(mem.read(OUT + 8, 8), mem.read(OUT + 16, 8))
            machine.run(AGENT, {RDI: ACT, RSI: OUT})
            require(mem.read(ACT, 1) == 0, "Agent digest return")
            return source.decode(), inner.hex(), mem.bytes_at(ACT + 1, 32).hex()
        return self.evaluate(run)


def table(columns, records):
    _n = len(columns.split(" "))
    for row in records:
        if len(row) != _n:
            raise ValueError('record has %d fields, header has %d: %r' % (len(row), _n, row))
    return "\n".join([columns.replace(" ", "\t")] + ["\t".join(map(str, row)) for row in records]) + "\n"


def lengths(oracle, specs):
    _, cid, fields = specs["SendToEvmWithData", False]
    results = []
    for human, sizes in [(False, (0, 1, 255, 256, 65535, 65536)),
                         (True, (0, 1, 14, 15, 126, 127, 32766, 32767))]:
        for size in sizes:
            buf, strings = record(cid, fields, 3)
            ptr = model.HEAP_BASE + 0x100000
            strings[-1] = (ptr, b"a" * size)
            struct.pack_into("<2Q", buf, 0x68, ptr, size)
            raw = bytes.fromhex(oracle.wire(75, buf, strings, True, human))
            results.append((int(human), size, len(raw), model.keccak256(raw).hex()))
    return results


def l1(oracle):
    fallback, outer = [], []
    for chain in range(4):
        for flags in (0, 2, 8, 10):
            status, calls = oracle.dispatch(0, bytes(512), [], chain, True, flags)
            require(status == 0x1a2 and len(calls) == 1, "fallback")
            fallback.append((chain, flags, oracle.rig.updates[0].hex(), calls[0]))
            # Vec<signature> (two U256 limbs plus v, aligned to 8), Box<Action>,
            # two addresses and a little-endian chain ID.
            count = chain
            buf = bytearray(512)
            struct.pack_into("<4Q", buf, 0, count, STR + 256, count, STR)
            buf[0x20:0x48] = bytes(range(21, 61))
            buf[0x48:0x68] = CHAIN_ID if count else bytes(32)
            sigs = (bytes(64) + bytes([27]) + bytes(7) +
                    bytes(range(64)) + bytes([128]) + bytes(7) +
                    bytes([15]) + bytes(31) + bytes([1]) + bytes(31) + bytes([255]) + bytes(7))
            strings = [(STR, struct.pack("<Q", 0x86)), (STR + 256, sigs)]
            status, calls = oracle.dispatch(52, buf, strings, chain, False, flags)
            require(status == 0x1a2 and len(calls) == 1, "envelope")
            outer.append((chain, flags, count, oracle.rig.updates[0].hex(), calls[0]))
    return fallback, outer


def routes(image):
    def targets(base):
        return [base + off for off in struct.unpack_from("<92i", image.blob, image.offset(base))]
    methods = rows(HERE.parent / "action-wire-variant-methods-115/arms.tsv")
    for idx, (standalone, payload) in enumerate(zip(targets(0x79a9f0), targets(0x79b120))):
        method = methods[idx]
        require(image.fde(standalone)[0] == 0x36c2050, "standalone arm")
        require(image.fde(payload)[0] == 0x36c3180 and payload == int(method["target_va"], 16), "payload arm")
        if standalone == 0x36c2085:
            kind = "Agent"
        elif standalone == 0x36c28a6:
            kind = "AgentSendAsset"
        elif standalone == 0x36c21d8:
            kind = "SendMultiSig"
        else:
            kind = "User"
        user = method["observed_arm_class"] == "indirect-call"
        require((kind == "User") == user, "mismatched arm pair")
        if user:
            slot = int(method["got_slot_va"], 16)
            require(image.relative()[slot] == int(method["relative_relocation_addend_va"], 16), "payload slot")
        yield idx, hex(standalone), hex(payload), kind, "User" if user else "Agent"


def agent_asset(oracle):
    buf = bytearray(512)
    strings = []
    for i in range(6):
        strings.append((STR + 24*i, bytes([65+i])))
        struct.pack_into("<3Q", buf, 24*i, 1, strings[-1][0], 1)
    struct.pack_into("<Q", buf, 144, NONCE)
    wire = oracle.wire(81, buf, strings, True, False)
    for multi in (False, True):
        for flags in (0, 4, 10, 16):
            status, calls = oracle.dispatch(81, buf, strings, 3, multi, flags)
            yield int(multi), flags, hex(status), wire, calls[0] if calls else "-"


def controls(oracle, specs):
    image = oracle.rig.image
    for slot, va in [(0x6403fc0, 0x161bd20), (0x6403fe0, 0x161bce0),
                     (0x64e95b0, 0x3bc9b20), (0x64e95b8, 0x3bca050),
                     (0x64e0ad8, 0x1536a90), (0x64e8d80, 0x3d38530)]:
        require(image.relative()[slot] == va, hex(slot))
        image.exact_fde(va)
    for key in (("SendToEvmWithData", False), ("SendToEvmWithData", True)):
        va, cid, fields = specs[key]
        buf, strings = record(cid, fields, 3)
        reference = oracle.wrapper(va, buf, strings)
        for offset in [fields["addressEncoding"][1], fields["hyperliquidChain"][1], cid, 0xb0 if not key[1] else 0xd8]:
            changed = bytearray(buf)
            changed[offset] ^= 1
            require(oracle.wrapper(va, changed, strings) != reference, "unobserved selector or ID")
        mutated = [(ptr, value if ptr != STR+512 else b"x"+value[1:]) for ptr, value in strings]
        require(oracle.wrapper(va, buf, mutated) != reference, "unobserved byte payload")
        missing = bytearray(buf)
        missing[0x60:0x68] = bytes(8)
        try:
            oracle.wrapper(va, missing, strings)
        except model.Halt as exc:
            require("outside every mapping" in str(exc), "unexpected invalid-vtable outcome")
        else:
            raise ValueError("null data vtable accepted")
        oracle.rig.set_mode(False)
        require(oracle.wrapper(va, buf, strings) == reference, "target sponge mismatch")
        oracle.rig.set_mode(True)
    record_outer = CHAIN_ID + bytes(range(32)) + struct.pack("<QB", NONCE, 3)
    def digests():
        return oracle.wrapper(ENVELOPE, record_outer, []), oracle.noop(3, 1, 1)
    reference = digests()
    oracle.rig.set_mode(False)
    require(digests() == reference, "envelope/Agent sponge mismatch")
    oracle.rig.set_mode(True)
    print("PASS 10 field mutations, 2 invalid vtables, 4 target sponge paths", flush=True)


def vectors(oracle, specs):
    methods = rows(HERE.parent / "action-wire-variant-methods-115/arms.tsv")
    crosswalk = rows(HERE.parent / "action-wire-variant-dispatch-crosswalk-115/crosswalk.tsv")
    outputs, types, admission = [], {}, []
    for row in methods:
        if row["observed_arm_class"] != "indirect-call":
            continue
        index = int(row["index"])
        variant = crosswalk[index]["rust_variant"]
        name = {"ApproveAgent3": "ApproveAgent", "Withdraw3": "Withdraw"}.get(variant, variant)
        for case in range(5):
            digests = []
            for multi in (False, True):
                va, cid, fields = specs[name, multi]
                buf, strings = record(cid, fields, case)
                if not multi:
                    wire = oracle.wire(index, buf, strings, case % 2 == 0, case >= 2)
                digests.append(oracle.wrapper(va, buf, strings))
                schema, = [s.decode() for s in oracle.rig.updates if s.startswith(model.PREFIX)]
                require(schema.startswith(model.PREFIX.decode() + name + "("), "action name")
                require(types.setdefault(va, schema) == schema, "unstable type")
            outputs.append([index, case, wire, *digests])
            _, cid, fields = specs[name, False]
            buf, strings = record(cid, fields, case)
            for multi in (False, True):
                tags = []
                for flags in range(17 if case == 3 else 1):
                    tag, calls = oracle.dispatch(index, buf, strings, case % 4, multi, flags)
                    expect = [digests[multi]] if flags in (0, 16) else []
                    require(calls == expect, (name, case, multi, flags, tag, calls, expect))
                    tags.append(hex(tag))
                if case == 3:
                    admission.append([index, int(multi), *tags])
    require(len(outputs) == 100 and len(types) == 40, "incomplete paired calls")
    outer = []
    for chain in range(4):
        buf = CHAIN_ID + bytes(range(32)) + struct.pack("<QB", NONCE, chain)
        outer.append((chain, oracle.wrapper(ENVELOPE, buf, [])))
        types[ENVELOPE], = [s.decode() for s in oracle.rig.updates if s.startswith(model.PREFIX)]
    noop = [(c, v, e, *oracle.noop(c, v, e)) for c in range(4) for v in range(2) for e in range(2)]
    fallback, multisig = l1(oracle)
    return {
        "routes.tsv": table("index standalone_va payload_va standalone payload", routes(oracle.rig.image)),
        "agent-asset.tsv": table("multi flags status wire digest", agent_asset(oracle)),
        "l1-payload.tsv": table("chain flags preimage digest", fallback),
        "multisig.tsv": table("chain flags count preimage digest", multisig),
        "lengths.tsv": table("hex length wire_length keccak256", lengths(oracle, specs)),
        "admission.tsv": table("index multi " + " ".join(map(str, range(17))), admission),
        "actions.tsv": table("index case wire standalone payload", outputs),
        "types.tsv": table("wrapper encode_type", [(hex(k), v) for k, v in sorted(types.items())]),
        "envelope.tsv": table("chain digest", outer),
        "noop.tsv": table("chain vault expiry source connection_id digest", noop),
    }


def main():
    image = model.load_image(expected=TARGET)
    print("RE-005-node115-action-signing", TARGET, flush=True)
    oracle = Oracle(image)
    specs = layouts()
    controls(oracle, specs)
    files = vectors(oracle, specs)
    for name, contents in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(contents)
        require(path.read_text() == contents, name)
        print(name, len(contents.splitlines()) - 1, hashlib.sha256(contents.encode()).hexdigest())


if __name__ == "__main__":
    main()
