"""RE-009 #3910. Infer helper families solely from outside #115 code and object shapes."""
from bisect import bisect_right
from collections import defaultdict
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

from extract import one, require, sha, word
from layout import (
    DYNAMIC, FDE, PAIR, PROJECTION, READER, RESUME, ROLES, ROW, TEXT, VECTOR,
    WORK, WRITER, secs,
)


def one_unique(values):
    return one(set(values))


def shapes(inputs):
    out = dict(inputs['helper_models'])
    for k in ("iterator", "guard", "guard_drop", "long_block", "block", "receipts", "systems", "map", "system",
              "receipt", "tree", "slices"):
        out[k] = dict(raw=inputs[k]["body"], fields=[f[0] for f in inputs[k]["fields"]])
    return out


def compatible(obj, candidate):
    current = bytearray(candidate)
    for off in obj["fields"]:
        current[off:off+4] = bytes(4)
    return current == bytes.fromhex(obj["raw"])


def survey(used, text, get):
    """Conservative incoming-reference negative. Even raw instruction-like matches count."""
    for opcode in (b"\xe8", b"\xe9", b"\x8d"):
        pos = -1
        while True:
            pos = text.find(opcode, pos+1)
            if pos < 0 or pos+(6 if opcode == b"\x8d" else 5) > len(text):
                break
            if opcode == b"\x8d" and text[pos+1] & 0xc7 != 5:
                continue
            off = pos+(2 if opcode == b"\x8d" else 1)
            dest = TEXT+off+4+word(text, off)
            if dest in used:
                used[dest].append(TEXT+pos)
    d = secs[".rela.dyn"]
    for site, _, value in struct.iter_unpack("<QQq", get(d["address"], d["size"])):
        if value in used:
            used[value].append(site)


class Search:
    def __init__(self, inputs, get, text):
        self.get = get
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.edge_cache = {}
        types = shapes(inputs)
        by_length = defaultdict(list)
        for name, obj in types.items():
            by_length[len(obj["raw"])//2].append((name, obj))
        self.hits = {name: [] for name in types}
        for a in sorted(FDE):
            if a in ROLES:
                continue
            length = self.size(a)
            if length not in by_length:
                continue
            body = get(a, length)
            for name, obj in by_length[length]:
                if compatible(obj, body):
                    self.hits[name].append(a)
        # Incoming-edge controls include disjoint E8s, a task-table LEA and a RELATIVE pointer.
        watch = ("block", "short_block", "map", "receipts", "writer_receipts", "systems",
                 "item", "iterator", "guard")
        self.used = {a: [] for name in watch for a in self.hits[name]}
        self.used.update({a: [] for a in (0x6449510, 0x2b2be60, *ROLES)})
        survey(self.used, text, get)
        require(self.used[PROJECTION] == [0x26984c4] and self.used[PAIR] == [0x26984f8]
                and 0x2b3de72 in self.used[0x6449510] and self.used[0x2b2be60] == [0x6449510],
                "reference survey controls")
        self.unused = {name: [a for a in self.hits[name] if not self.used[a]] for name in watch}

    def size(self, a):
        require(a not in ROLES, "a subject cannot supply its own edges or FDE extent")
        return word(self.get(FDE[a]+12, 4), 0)

    def edge(self, a, site):
        """Direct call or jump at a given instruction offset within a separate function."""
        if a not in self.edge_cache:
            n = self.size(a)
            code = list(self.cs.disasm(self.get(a, n), a))
            require(sum(i.size for i in code) == n, "incomplete witness disassembly")
            self.edge_cache[a] = {
                i.address-a: i.operands[0].imm for i in code
                if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM
            }
        return self.edge_cache[a][site]

    def unique(self, name):
        return one(self.hits[name])

    def interval(self, b):
        # The BlockBody cleanup has an unwind call to the header vector.
        # Rust monomorphizations of the three sibling fields cluster around it.
        v = self.edge(b, 0x188)
        require(self.size(v) == 208 and b < v, "header vector extent")
        i = bisect_right(self.hits["systems"], v)
        if i == len(self.hits["systems"]):
            return None
        return b, v, self.hits["systems"][i]

    def family(self, b, wide):
        b, v, systems = self.interval(b)
        mapping = one(a for a in self.hits["map"] if b < a < v)
        kind = "writer_receipts" if wide else "receipts"
        # The receipt vector can follow the system wrapper (0x5601e50).
        # Predict it as the first compatible release after the map.
        receipts = self.hits[kind][bisect_right(self.hits[kind], mapping)]
        return dict(block=b, header_vector=v, mapping=mapping, receipts=receipts, systems=systems)

    def groups(self):
        blocks = self.hits["block"]+self.hits["short_block"]+self.hits["long_block"]
        out = {}
        for a in (READER, PAIR, ROW, WRITER):
            b = one(b for b in blocks if b < a < self.edge(b, 0x188))
            out[a] = self.family(b, a == WRITER)
        require(len(self.hits["long_block"]) == 2
                and all(x["block"] not in self.hits["long_block"] for x in out.values()),
                "3-CGU long block negative")
        # Disjoint owners independently test the association of three nearby
        # field specializations with each BlockBody, including both layouts.
        controls = {}
        for owner, wide, block, mapping, receipts, systems in [
            (0x183e710, False, 0x68a, 0x727, 0x745, 0x736),
            (0x2a2cb70, False, 0x1942, 0x213b, 0x2209, 0x244d),
            (0x2a978d0, False, 0x5f, 0x2ff, 0x298, 0x2f0),
            (0x2ded1b0, False, 0xb6, 0x36f, 0x30e, 0x360),
            (0x3fbb420, True, 0x28, 0x253, 0x238, 0x244),
            (0x51c4ee0, True, 0x28, 0x253, 0x238, 0x244),
            (0x5601e50, True, 0x2ab9, 0x3cc4, 0x3cde, 0x3cd1),
        ]:
            b = self.edge(owner, block)
            require(b in blocks, "external block witness")
            group = self.family(b, wide)
            for name, site in (("mapping", mapping), ("systems", systems), ("receipts", receipts)):
                require(self.edge(owner, site) == group[name], "disjoint family control")
            controls[hex(owner)] = group
        exception = controls["0x5601e50"]
        require(exception["receipts"] > exception["systems"], "ordering counterexample")
        require(out[READER] == controls["0x183e710"], "reader witness")
        # A second reader, an iterator and the scan independently choose the inputs.
        require(self.edge(0x1968f20, 0x2506) == self.edge(0x1968f20, 0x2c4e) == READER
                and self.edge(0x1968f20, 0x2c9b) == out[READER]["mapping"]
                and self.edge(0x1968f20, 0x2cf8) == out[READER]["receipts"]
                and self.edge(0x1968f20, 0x2ceb) == out[READER]["systems"], "decoder cleanup")
        require(out[PAIR]["receipts"] == self.edge(0x2677f20, 0x238) == self.edge(0x26831d0, 0x185)
                and out[PAIR]["systems"] == self.edge(0x267fd40, 0x276)
                == self.edge(0x2689540, 0x274), "pair wrappers")
        require(out[WRITER]["block"] == self.edge(0x57db540, 0x3d)
                == self.edge(0x57db540, 0x2b), "writer body")
        require(self.edge(0x5828a30, 0x489) == self.edge(0x5828a30, 0x538) == WRITER,
                "writer release")
        for name, key, owners in [
            ("block", "block", (PAIR, ROW)), ("map", "mapping", (PAIR, ROW, WRITER)),
            ("systems", "systems", (ROW, WRITER)), ("receipts", "receipts", (ROW,)),
            ("writer_receipts", "receipts", (WRITER,)),
        ]:
            require(self.unused[name] == sorted(out[a][key] for a in owners), "retained uses "+name)
        return out, controls

    def projection(self):
        iterator, guard = self.unique("iterator"), self.unique("guard")
        require(not self.used[iterator] and not self.used[guard], "outside iterator or guard use")
        require(self.edge(0x2698000, 0x4c4) == PROJECTION and self.edge(0x2698000, 0x4f8) == PAIR,
                "scan calls")
        row = self.edge(iterator, 0x40)
        require(row == self.edge(iterator, 0x8f) == self.edge(0x2827640, 0x40) == ROW, "iterator row")
        alternate = self.edge(guard, 0x30)
        require(alternate == self.edge(guard, 0x8f) and self.size(alternate) == 555
                and len(self.hits["guard_drop"]) == 2 and alternate in self.hits["guard_drop"]
                and alternate != row, "guard discrepancy")
        # The other 555-byte copy also proves that the local ordering rule
        # cannot predict the receipt wrapper across all row representations.
        peer = one(a for a in self.hits["guard_drop"] if a != alternate)
        block = self.edge(peer, 0x28)
        require(block in self.hits["long_block"] and self.size(self.edge(alternate, 0x28)) == 125,
                "guard block variants")
        _, v, systems = self.interval(block)
        require(block < peer < v and self.edge(peer, 0x203) == systems
                and self.edge(peer, 0x212) == one(a for a in self.hits["map"] if block < a < v)
                and self.edge(peer, 0x43) == self.edge(systems, 7) == VECTOR
                and self.edge(alternate, 0x43) == self.unique("system")
                and self.size(self.edge(peer, 0x34)) == 520, "alternate guard fields")
        return dict(row=row, guard=guard, iterator=iterator, other=alternate, peer=peer)

    def row(self, group, owner):
        r, s, m = group["receipts"], group["systems"], group["mapping"]
        tree, slices = self.edge(m, 0x95), self.edge(m, 0xb9)
        require(tree in self.hits["tree"] and slices in self.hits["slices"]
                and slices == self.edge(m, 0xc4) == self.edge(m, 0x102), "map fields")
        if owner == WRITER:
            receipt = self.edge(r, 7)
            require(receipt in self.hits["receipt_loop"] and self.edge(0x51c4ee0, 0x37) == receipt
                    and self.edge(s, 7) == self.edge(0x51c4ee0, 0x65) == VECTOR, "writer vector roles")
        else:
            receipt = self.edge(r, 0x2d)
            require(receipt in self.hits["receipt"] and self.edge(r, 0x8d) == receipt
                    and self.edge(s, 7) == self.unique("system"), "reader vector roles")
        return dict(group, receipt=receipt, system=self.edge(s, 7), tree=tree, slices=slices)

    def vector(self):
        # Predict the item twice. Only one copy shares the disjoint
        # receipt walker's log release. Separately require no surviving use.
        walker = self.edge(0x51c4ee0, 0x37)
        receipt = one_unique(dest for dest in self.edge_list(walker) if dest in self.hits["receipt"])
        log = self.edge(receipt, 0xbc)
        require(log in self.hits["log"], "receipt log")
        self.item_edges = {}
        for a in self.hits["item"]:
            tx, opt, release = [self.edge(a, site) for site in (0xc, 0xba, 0xdc)]
            require(opt in self.hits["optional"] and release in self.hits["log"]
                    and self.edge(opt, 0xac) == release, "element calls")
            self.item_edges[hex(a)] = dict(transaction=tx, optional=opt, log=release,
                                           transaction_size=self.size(tx))
        item = one(a for a in self.hits["item"] if self.item_edges[hex(a)]["log"] == log)
        require(item == one(self.unused["item"]), "receipt and retained-use tests disagree")
        tx, opt = self.edge(item, 0xc), self.edge(item, 0xba)
        require(self.size(tx) == 637, "transaction extent")
        peer = self.edge(0x3fbb420, 0x65)
        require(self.size(peer) == 431 and self.edge(peer, 0x18f) in self.hits["item"]
                and self.edge(peer, 0x18f) != item, "other system vector")
        return dict(item=item, transaction=tx, optional=opt, log=log)

    def edge_list(self, addr):
        if addr not in self.edge_cache:
            buf = self.get(addr, self.size(addr))
            return [i.operands[0].imm for i in self.cs.disasm(buf, addr)
                    if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM]
        return list(self.edge_cache[addr].values())



def runtime_sites(text):
    # The registered dependencies have independent, completely placed rebuilds.
    # Search their entire code in disjoint text, including all displacements.
    sites = {}
    for role, packet, off, n in [
        ("_rjem_sdallocx", "jemalloc-source-link", 84307, 165),
        ("_rjem_realloc", "jemalloc-source-link", 70359, 7975),
        ("handle_alloc_error", "reserve-growth", 19, 19),
        ("panic_in_cleanup", "sysroot-call-link", 3181, 20),
        ("rust_eh_personality", "std-vtable-link", 4788, 1439),
    ]:
        name = ("RE-001-node115-reserve-growth/linked.bin" if packet == "reserve-growth"
                else "RE-002-node115-"+packet+"/linked-code.bin")
        b = (WORK/name).read_bytes()[off:off+n]
        i = text.find(b)
        require(len(b) == n and i >= 0 and text.find(b, i+1) < 0, "unique runtime code")
        site = slot(("relative", TEXT+i))
        sites[role] = dict(path=str(WORK/name), offset=off, size=n, sha256=sha(b),
                           destination=TEXT+i, slot=site)
    sites["memmove"] = dict(slot=slot(("glob", "memmove")))
    return sites


def slot(value):
    return one(a for a, record in DYNAMIC.items() if record == value)


def direct_symbols(inputs, owner):
    if owner == PROJECTION:
        return {k: inputs[k]["symbol"] for k in ("row", "guard", "iterator")}
    if owner in (PAIR, READER, ROW):
        table = {k: inputs[k]["symbol"] for k in (
            "block", "receipt", "system", "tree", "slices", "receipts", "systems", "map")}
        table["mapping"] = table.pop("map")
        return table
    if owner == VECTOR:
        return {"item": "drop_in_place$LT$node115_archive_block..wire..SystemTxWire",
                "transaction": "transaction..TransactionWire", "optional": "option..Option",
                "log": "alloy_primitives..log..Log"}
    require(owner == WRITER, "unknown caller")
    return {"block": "hlevm..BlockBody", "receipt": "_$LT$alloc..vec..Vec",
            "system": "_$LT$evm_block_node_176cc20..Entries",
            "tree": "btree..map..IntoIter", "slices": "drop_in_place$LT$$u5b$",
            "receipts": "drop_in_place$LT$alloc..vec..Vec",
            "systems": "drop_in_place$LT$evm_block_node_176cc20..Entries",
            "mapping": "drop_in_place$LT$evm_block_node_176cc20..maps..Map"}


def place(inputs, owner, choices, runtime):
    obj = inputs[ROLES[owner]]
    raw = bytes.fromhex(obj["body"])
    result = bytearray(raw)
    refs = []
    symbols = direct_symbols(inputs, owner)
    roles = set()
    left = 0
    for off, sym, kind, add in obj["fields"]:
        require(left <= off <= len(raw)-4 and raw[off:off+4] == bytes(4) and add == -4,
                "displacement boundary or addend")
        left = off+4
        if kind == 9:
            key = one(k for k in runtime if sym.endswith(k))
            dest = runtime[key]["slot"]
            got = secs[".got"]
            require(got["address"] <= dest < got["address"]+got["size"], "GOT")
        else:
            require(kind == 4 and raw[off-1] == 0xe8, "direct call")
            if sym == "_Unwind_Resume":
                key, dest = sym, RESUME
            else:
                if owner in (WRITER, VECTOR):
                    key = one(k for k, token in symbols.items() if token in sym)
                else:
                    name = sym.removeprefix(".text.")
                    key = one(k for k, token in symbols.items() if token == name)
                dest = choices[key]
                roles.add(key)
        struct.pack_into("<i", result, off, dest+add-owner-off)
        refs.append(dict(offset=off, type=kind, addend=add, role=key, destination=dest))
    require(roles == set(symbols), "incomplete call roles")
    return bytes(result), refs


def predict(inputs, get, text):
    search = Search(inputs, get, text)
    families, controls = search.groups()
    choices = {a: search.row(group, a) for a, group in families.items()}
    choices[PROJECTION] = search.projection()
    choices[VECTOR] = search.vector()
    runtime = runtime_sites(text)
    results = {a: place(inputs, a, choices[a], runtime) for a in ROLES}
    tables = {}
    for addr in (0x6404008, 0x64040e8, 0x64040c0, 0x64bc5a8):
        methods = [DYNAMIC[addr+i] for i in range(0, 40, 8)]
        require(all(t == "relative" and a in FDE for t, a in methods), "payload table")
        tables[hex(addr)] = [a for _, a in methods]
    require(len({v[4] for v in tables.values()}) == 4, "distinct dispatch possibilities")
    evidence = dict(runtime=runtime, item_edges=search.item_edges, payload_examples=tables,
                    control_families=controls, candidates=search.hits, unused=search.unused,
                    incoming={hex(a): refs for a, refs in sorted(search.used.items())},
                    assignments={hex(a): choices[a] for a in ROLES})
    return results, evidence

