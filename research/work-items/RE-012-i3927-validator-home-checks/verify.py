"""RE-012 #3927. The checks of the run-validator wallet, 0x24b7920, run on the target bytes."""
import argparse
import json
from pathlib import Path
import random
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import x86_115 as x  # noqa: E402

ENTRY = 0x24b7920
FDE = (0x24b7920, 0x24b8a7f)
MEMCPY, FREE, MEMCMP, PANIC, LOG = 0x64df508, 0x64df4a0, 0x64dfb50, 0x64df6b8, 0x64e0b18
KEYS, SIGNERS, DRAIN, PUBLIC, NODE_IPS = 0x46f3fc0, 0x451d7f0, 0x2447f90, 0x1562670, 0x5b2aa70
# Row iterator, IPv4 parser and both lookups in the node_ips map.
REAL = {0x23872a0, 0x167ccb0, 0x57f8e00, 0x4d38140}
NONE = 1 << 63
CHAINS = {1:"SANDBOX", 2:"TESTNET", 3:"MAINNET"}
STATE = x.HEAP_BASE+0x1000


class Done(Exception):
    pass


def check(ok, what):
    if not ok:
        raise SystemExit(f"FAILED {what}")


def main_keys():
    """The keys that 0x46f3fc0 selects (RE-015-node115-chain-set-selectors), from the Rust model."""
    text = (ROOT/"src/node-runtime/src/home_node.rs").read_text()
    out = {}
    for chain, name in CHAINS.items():
        body = re.search(rf"const {name}: \[Address; 4\] = \[(.*?)\];", text, re.S)[1]
        raw = bytes(int(v, 16) for v in re.findall(r"0x([0-9a-f]{2})", body))
        out[chain] = [raw[i:i+20] for i in range(0, 80, 20)]
    return out


MAIN = main_keys()


class Trace(x.Machine):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.real = frozenset(REAL)
        self.relative = img_rel = img.relative()
        self.memory.statics = {0x64f01d8:0}
        slot = {MEMCPY:self.done, FREE:lambda m: None, PANIC:self.panic, LOG:self.log}
        for at, hook in slot.items():
            value = self.memory.read(at, 8) or at
            self.memory.statics[at] = img_rel.get(at, value) if at in img_rel else at
            self.slots[self.memory.statics[at]] = hook
        self.memory.statics[MEMCMP] = MEMCMP
        self.slots[MEMCMP] = self.memcmp
        for at, target in ((0x64e5be8, KEYS), (0x64e0b48, PUBLIC), (0x64e5bf0, NODE_IPS)):
            check(img_rel[at] == target, f"slot {at:#x}")
            self.memory.statics[at] = target
        for at in (0x64e0ae0, 0x64e5c08, 0x64e1f90):  # Formatters.
            self.memory.statics[at] = img_rel[at]
        self.slots |= {KEYS:self.keys, PUBLIC:self.public, NODE_IPS:self.node_ips}
        self.calls = {SIGNERS:self.signers, DRAIN:lambda m: m.memory.write(m.regs[x.RDI], 8, 0)}

    def alloc(self, data, align=8):
        at = self.top = -(-self.top//align)*align
        self.memory.put_bytes(at, data)
        self.top += len(data)
        return at

    def tree(self, rows, size, count, edges, put):
        """A B-tree with leaves of five rows. Returns (root, height, len)."""
        def node(part, height):
            at = self.alloc(bytes(size))
            for i, row in enumerate(part):
                put(at, i, row)
            self.memory.write(at+count, 2, len(part))
            return at
        if not rows:
            return 0, 0, 0
        if len(rows) <= 11:
            return node(rows, 0), 0, len(rows)
        leaves = [rows[i:i+5] for i in range(0, len(rows), 6)]
        root = node(rows[5::6], 1)
        if len(rows)%6 == 0:  # No empty last leaf.
            leaves.append([])
            raise AssertionError("row count")
        for i, part in enumerate(leaves):
            leaf = node(part, 0)
            self.memory.write(leaf, 8, root)
            self.memory.write(leaf+count-2, 2, i)
            self.memory.write(root+edges+8*i, 8, leaf)
        return root, 1, len(rows)

    def ring(self, rows, width, turn):
        cap = len(rows)+3
        head = turn%cap
        buf = self.alloc(bytes([0xcd])*(cap*width))
        for i, row in enumerate(rows):
            self.memory.put_bytes(buf+(head+i)%cap*width, row.ljust(width, b"\xcd"))
        return cap, buf, head, len(rows)

    # Stand-ins for the callees. Each writes what the packets in the README say the target does.
    def keys(self, _):
        self.chain_asked = self.regs[x.RDI]
        self.regs[x.RAX] = self.alloc(bytes(24))

    def signers(self, _):
        profiles = {bytes.fromhex(k):bytes.fromhex(s) for k, _, s in self.case["profiles"]}
        rows = sorted({profiles[k] for k in MAIN[self.case["chain"]] if k in profiles})
        at = self.alloc(bytes(0xe8))
        for i, row in enumerate(rows):
            self.memory.put_bytes(at+8+20*i, row)
        self.memory.write(at+0xe6, 2, len(rows))
        self.memory.put_bytes(self.regs[x.RDI], struct.pack("<3Q", at if rows else 0, 0, len(rows)))

    def public(self, _):
        text = self.case["public_ip"].encode()
        body = struct.pack("<6Q", 0, 1, 0, len(text), self.alloc(text, 1), len(text))
        self.memory.put_bytes(self.regs[x.RDI], body)

    def node_ips(self, _):
        m, wallet = self.memory, bytes.fromhex(self.case["wallet"])
        check(self.regs[x.RSI] == self.case["chain"], "chain of node_ips")
        check(self.regs[x.RDX] == STATE+0xd88, "context of node_ips")
        check(m.bytes_at(self.regs[x.RCX], 21) == b"\1"+wallet, "identity of node_ips")
        rows = [(bytes.fromhex(k), bytes(map(int, ip.split(".")))) for k, ip in self.case["node_ips"]]
        if self.case["tree"]:
            def put(at, i, row):
                m.put_bytes(at+8+20*i, row[0])
                m.put_bytes(at+0xe4+4*i, row[1])
            head = (NONE, *self.tree(rows, 0x178, 0x112, 0x118, put))
        else:
            head = self.ring([k+ip for k, ip in rows], 24, self.case["turn"])
        m.put_bytes(self.regs[x.RDI], struct.pack("<4Q", *head)+bytes(72))

    def memcmp(self, _):
        a, b = (self.memory.bytes_at(self.regs[r], self.regs[x.RDX]) for r in (x.RDI, x.RSI))
        self.regs[x.RAX] = ((a > b)-(a < b)) & 0xffffffff

    def done(self, _):
        raise Done

    def value(self, pointer, show):
        m = self.memory
        if show == 0x24a7c50:
            return m.bytes_at(self.relative[pointer], m.read(pointer+8, 8)).decode()
        if show in (0x150d0c0, 0x581fe40):
            return "0x"+m.bytes_at(pointer, 20).hex()
        if show == 0x2485330:
            return m.bytes_at(m.read(pointer+8, 8), m.read(pointer+16, 8)).decode()
        if show == 0x24b8a80:
            return ".".join(map(str, m.bytes_at(pointer, 4)))
        raise SystemExit(f"FAILED formatter {show:#x}")

    def text(self, at, values):
        out, values = "", iter(values)
        while (n := self.memory.read(at, 1)) != 0:
            at += 1
            if n == 0xc0:
                out += next(values)
            else:
                check(n < 0x80, "template")
                out += self.memory.bytes_at(at, n).decode()
                at += n
        check(next(values, None) is None, "argument count")
        return out

    def args(self, at, n):
        return [struct.unpack("<2Q", self.memory.bytes_at(at+16*i, 16)) for i in range(n)]

    def panic(self, _):
        template, args, where = (self.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        n = 2
        if self.memory.bytes_at(template, 2) == b"\xc0\x31":
            n = 3
        text = self.text(template, [self.value(*arg) for arg in self.args(args, n)])
        self.result = dict(panic=text, line=self.memory.read(where+16, 4))
        raise Done

    def log(self, _):
        m = self.memory
        rows = self.args(self.regs[x.RDX], 3)
        check([f for _, f in rows] == [0x2600610, 0x2600890, 0x2600990], "formatters of the warning")
        inner = m.read(rows[0][0], 8), m.read(rows[0][0]+8, 8)
        kind = m.read(m.read(inner[1], 8), 1)
        check(kind == 1, "kind of the parse error")  # Ipv4 of AddrKind
        name = self.text(inner[0], ["invalid IPv4 address syntax"])
        string, ip = m.read(rows[1][0], 8), m.read(rows[2][0], 8)
        public = self.value(string, 0x2485330)
        self.warning = self.text(self.regs[x.RSI], [name, json.dumps(public, sort_keys=True), self.value(ip, 0x24b8a80)])

    def outcome(self, case):
        self.case, self.top = case, STATE+0x1000
        self.result = self.warning = self.chain_asked = None
        m = self.memory
        m.reset()
        m.put_bytes(STATE, bytes([0xcd])*0x1000)
        m.write(STATE+0xb9a, 1, case["chain"])
        rows = []
        for key, ip, signer in case["profiles"]:
            value = bytes([0xab])*0x38+bytes(map(int, ip.split(".")))+bytes.fromhex(signer)
            rows.append((bytes.fromhex(key), value.ljust(0x58, b"\xab")))
        if case["tree"]:
            def put(at, i, row):
                m.put_bytes(at+0x3d0+20*i, row[0])
                m.put_bytes(at+8+0x58*i, row[1])
            head = (NONE, *self.tree(rows, 0x510, 0x4ae, 0x4b0, put))
        else:
            head = self.ring([k.ljust(24, b"\xab")+v for k, v in rows], 0x70, case["turn"])
        m.put_bytes(STATE+0xe58, struct.pack("<4Q", *head))
        wallet = self.alloc(bytes([0xee])*0x98)
        m.put_bytes(wallet+0x80, bytes.fromhex(case["wallet"]))
        out = self.alloc(bytes(0xb8))
        box = self.alloc(struct.pack("<Q", STATE))
        try:
            self.run(ENTRY, {x.RDI:out, x.RSI:box, x.RDX:wallet})
            raise SystemExit("FAILED no end")
        except Done:
            pass
        if self.result is None:
            check(self.chain_asked == case["chain"], "chain of the main keys")
            self.result = dict(home=self.value(self.regs_ip(), 0x24b8a80))
        if self.warning is not None:
            self.result["warning"] = self.warning
        return self.result

    def regs_ip(self):
        """The IP of the profile, still at rsp+0xc of the frame."""
        return self.regs[x.RSP]+0xc


def cases():
    rng = random.Random(3927)
    address = lambda: rng.randbytes(20).hex()  # noqa: E731
    ips = lambda: ".".join(str(rng.choice((0, 1, 10, 77, 127, 192, 255))) for _ in range(4))  # noqa: E731
    texts = ["", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.256", " 1.2.3.4", "1.2.3.4\n", "::1", "localhost",
             "255.255.255.2550", "1.2.3.4 5.6.7.8", "0x1.2.3.4"]
    for number in range(480):
        chain = 1+number%3
        size = rng.choice((0, 1, 2, 3, 5, 8, 11, 13, 17, 20))
        keys = {address() for _ in range(size)}
        keys.update(k.hex() for k in rng.sample(MAIN[chain], rng.randrange(5)))
        if rng.random() < .1:
            keys.update(k.hex() for k in MAIN[1+chain%3])
        while len(keys)%6 == 0 and keys:
            keys.add(address())
        # Few signers, so that one often signs for more than one validator.
        pool = [address() for _ in range(max(1, len(keys)*rng.choice((1, 2))//2))]
        profiles = [[key, ips(), rng.choice(pool)] for key in sorted(keys)]
        wallet = rng.choice(pool) if rng.random() < .9 else address()
        found = [ip for _, ip, signer in profiles if signer == wallet]
        public = rng.choice([found[-1] if found else ips()]*5+[found[0] if found else ips(), ips(), rng.choice(texts)])
        member = {s for _, _, s in profiles if rng.random() < .6}
        if rng.random() < .8:
            member.add(wallet)
        while len(member)%6 == 0 and member:
            member.add(address())
        yield dict(chain=chain, wallet=wallet, profiles=profiles, public_ip=public,
                   node_ips=[[key, ips()] for key in sorted(member)], tree=rng.random() < .4,
                   turn=rng.randrange(40))




def controls(img, rows):
    out = []
    for at, old, new, what in (
            (0x24b7a70+4, 0x54, 0x50, "signer of a ring row"),
            (0x24b7adf+2, 0x50, 0x54, "IP of a ring row"),
            (0x24b7b8d+4, 0x3c, 0x38, "signer of a tree row"),
            (0x24b7be5+1, 0x84, 0x85, "je for a wallet without a validator"),
            (0x24b7f40+1, 0x84, 0x85, "je past the exemption of the IP check"),
            (0x24b7f48+1, 0x85, 0x84, "jne past the IP panic"),
            (0x24b812a+1, 0x85, 0x84, "jne past node_ips"),
            (0x24b81b6+1, 0x83, 0x82, "jae of the ring lookup"),
            (0x24b818a, 0x74, 0x75, "je of the tree lookup")):
        check(img.blob[img.offset(at)] == old, f"control {at:#x}")
        trace, changed = Trace(img, {at:new}), 0
        for case, want in rows:
            try:
                changed += trace.outcome(case) != want
            except (x.Halt, x.EvidenceError, SystemExit):
                changed += 1
        check(changed > 0, f"insensitive {at:#x}")
        out.append(dict(va=hex(at), what=what, old=old, new=new, changed=changed, of=len(rows)))
    return out


def copy(to, start, size):
    """Operands of a memcpy between stack slots."""
    return [f"lea rdi, [rsp + {to:#x}]", f"lea rsi, [rsp + {start:#x}]", f"mov edx, {size:#x}"]


# Startup result O at rsp+`result`, value under construction at rsp+0x3210, `join` its moves.
# `arms`: (function, base of O, stores of tag and address). O+0x308 is the tag, O+0x309 the address.
POLLERS = [
    dict(poller=0x2aeaef0, call=(0x2aec151, 0x2af0660), result=0x3e0, launch=0x2aecc14, temp=0x1880, moves=(0x1f50, 0x2740),
         validator=(0x2af0660, 0x2158, 0x2af0df0), other=(0x2af45f0, "rbp")),
    dict(poller=0x2cb6500, call=(0x2cb7771, 0x2cbbbe0), result=0x730, launch=0x2cb8234, temp=0x3e0, moves=(0x2740, 0x1f50),
         validator=(0x2cbbbe0, 0x2d50, 0x2cbc3f5), other=(0x2cc1120, "r12")),
]


def signer_origin(img):
    """Follow the Option at state +0x9d0 back to the two startup arms."""
    import capstone
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    done = 0

    def body(entry):
        start, end = img.exact_fde(entry)[:2]
        at = img.offset(start)
        return [(i.address, f"{i.mnemonic} {i.op_str}", i) for i in engine.disasm(img.blob[at:at+end-start], start)]

    def expect(rows, wanted, what):
        """`wanted` in this order, each text once."""
        nonlocal done
        last = 0
        for text in wanted:
            found = [va for va, row, _ in rows if row == text and va > last]
            check(found, f"{what}: {text}")
            last, done = found[0], done+1
        return last

    for p in POLLERS:
        rows = body(p["poller"])
        call, startup = p["call"]
        check((call, f"call {startup:#x}") in [row[:2] for row in rows], "startup call")
        rows = [row for row in rows if call < row[0] <= p["launch"]]
        temp, (first, second) = p["temp"], p["moves"]
        expect(rows, [
            *copy(0x1bd0, p["result"], 0x380),
            # The Option has 21 bytes, so it takes two registers.
            "movups xmm0, xmmword ptr [rsp + 0x1ed8]", "movups xmm1, xmmword ptr [rsp + 0x1ee8]",
            "movaps xmmword ptr [rsp + 0x1e0], xmm1", "movaps xmmword ptr [rsp + 0x1d0], xmm0",
            "movaps xmm0, xmmword ptr [rsp + 0x1d0]", "movaps xmm1, xmmword ptr [rsp + 0x1e0]",
            f"movaps xmmword ptr [rsp + {temp+0xb0:#x}], xmm1", f"movaps xmmword ptr [rsp + {temp+0xa0:#x}], xmm0",
            *copy(0x3210+0x6b8, temp, 0x138),
            f"lea rdi, [rsp + {first:#x}]", "mov edx, 0x7f0", "mov rsi, r15",
            *copy(second, first, 0x7f0),
            f"movups xmm0, xmmword ptr [rsp + {second+0x758:#x}]", f"movups xmm1, xmmword ptr [rsp + {second+0x768:#x}]",
            "movups xmmword ptr [rbx + 0x9d0], xmm0", "movups xmmword ptr [rbx + 0x9e0], xmm1",
            "cmp byte ptr [rbx + 0x9d0], 0"], f"poller {p['poller']:#x}")
        # No other direct store to the slots on the way.
        for slot, wanted in {0x1ed8:[], 0x1d0:[0, 16], temp+0xa0:[0, 16], 0x3968:[], first+0x758:[],
                             second+0x758:[]}.items():
            stores = []
            for _, _, i in rows:
                to = i.operands[0] if i.operands else None
                if (to is not None and to.type == capstone.x86.X86_OP_MEM and to.access & capstone.CS_AC_WRITE
                        and to.mem.base == capstone.x86.X86_REG_RSP and to.mem.index == 0
                        and to.mem.disp < slot+0x15 and slot < to.mem.disp+to.size):
                    stores.append(to.mem.disp-slot)
            check(sorted(stores) == wanted, f"stores to {slot:#x}: {stores}")
        entry, out, call = p["validator"]
        rows = body(entry)
        check((call, f"call {ENTRY:#x}") in [row[:2] for row in rows], "call of the checks")
        rows = [row for row in rows if row[0] >= call]
        saved = 0x2e0 if entry == 0x2af0660 else 0x2f0
        expect(rows, ["movdqu xmm0, xmmword ptr [rbx + 0x158]", "movdqu xmmword ptr [rbx + 0x540], xmm0",
                      "mov eax, dword ptr [rbx + 0x168]", "mov dword ptr [rbx + 0x550], eax"], "address of the wallet")
        expect(rows, ["mov eax, dword ptr [rbx + 0x550]", f"mov dword ptr [rsp + {saved+16:#x}], eax",
                      "movups xmm0, xmmword ptr [rbx + 0x540]", f"movaps xmmword ptr [rsp + {saved:#x}], xmm0",
                      f"movaps xmm0, xmmword ptr [rsp + {saved:#x}]", f"movups xmmword ptr [rsp + {out+0x309:#x}], xmm0",
                      f"mov eax, dword ptr [rsp + {saved+16:#x}]", f"mov dword ptr [rsp + {out+0x319:#x}], eax",
                      f"mov byte ptr [rsp + {out+0x308:#x}], 0"], "Some of run-validator")
        entry, base = p["other"]
        expect(body(entry), [f"mov byte ptr [{base} + 0x308], 1"], "None of run-non-validator")
    return done


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    img = x.load_image()
    check(tuple(img.exact_fde(ENTRY)[:2]) == FDE, "extent")
    trace = Trace(img)
    rows = [(case, trace.outcome(case)) for case in cases()]
    def kind(row):
        return str(row.get("line", "accepted"))+(" after a warning" if "warning" in row else "")
    counts = {}
    for _, row in rows:
        counts[kind(row)] = counts.get(kind(row), 0)+1
    seen = sum(FDE[0] <= pc < FDE[1] for pc in trace.seen)
    print(len(rows), "wallets through", seen, "instructions of 0x24b7920:", dict(sorted(counts.items())), flush=True)
    carried = signer_origin(img)
    print(carried, "instructions carry the signer from the startup result to the node_disabler launch in the two pollers")
    record = dict(target=x.SHA256, function=[hex(v) for v in FDE], cases=len(rows), outcomes=dict(sorted(counts.items())),
                  carried=carried, controls=controls(img, rows[:120]))
    print(len(record["controls"]), "byte patches each change outcomes")
    lines = "".join(json.dumps(dict(case, want=want), separators=(",", ":"), sort_keys=True)+"\n" for case, want in rows)
    for name, text in (("cases.jsonl", lines), ("records.json", json.dumps(record, indent=1, sort_keys=True)+"\n")):
        if save:
            (HERE/name).write_text(text)
        check((HERE/name).read_text() == text, name)


if __name__ == "__main__":
    main()
