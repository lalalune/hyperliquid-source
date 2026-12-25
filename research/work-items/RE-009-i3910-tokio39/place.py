"""Predict signed fields from disjoint FDEs, linked slots and Rust compiler inputs."""
from bisect import bisect_right
from collections import defaultdict
import csv
import re
from struct import unpack_from, iter_unpack, pack_into

import capstone as cs
from project import START, HERE, Path, check, raw, sha, only

EDGES = HERE / "callers.tsv"
TOKIO = Path("src/net-utils/vendor/tokio-1.53.1")
OLD = Path("src/node115-db/vendor/tokio-1.52.3")


def relax(buf, off):
    # x86-64 psABI initial-exec to local-exec, the same two cases as task-link.
    rex, op, modrm = buf[off-3:off]
    check(rex in (0x48, 0x4c) and op in (0x8b, 0x03) and modrm & 0xc7 == 5, "IE load")
    reg = modrm >> 3 & 7
    if op == 0x8b:
        buf[off-3:off] = bytes([0x48 if rex == 0x48 else 0x49, 0xc7, 0xc0 | reg])
    else:
        check(reg != 4, "LEA with no SIB")
        buf[off-3:off] = bytes([0x48 if rex == 0x48 else 0x4d, 0x8d, 0x80 | reg << 3 | reg])


def prepare(fn):
    body = bytearray(raw(fn))
    prev = 0
    for off, ty, add, _ in fn["fields"]:
        check(ty in (2, 4, 9, 22, 23) and add in ((0, 8) if ty == 23 else (-4,)), "field type")
        check(prev <= off-(3 if ty == 22 else 0) and off+4 <= len(body), "ordered fields")
        check(body[off:off+4] == bytes(4), "initial relocation bytes")
        if ty == 22:
            relax(body, off)
        prev = off+4
    return body


def resolve(sym):
    pairs = (("7CONTEXT", "runtime_tls"), ("LOCAL_PANIC_COUNT", "local_count"),
             ("GLOBAL_PANIC_COUNT", "global_count"), ("core..Stage", "stage"),
             ("core..Cell", "cell"), ("TaskIdGuard", "task_id_guard"),
             ("_Unwind_Resume", "resume"), ("_rust_panic_cleanup", "catch"),
             ("panic_in_cleanup", "cleanup"), ("9panic_fmt", "panic_fmt"),
             ("5panic", "panic"), ("7destroy", "destroy"), ("8register", "register"),
             ("7Display3fmt", "display"), ("memcpy", "memcpy"), ("sdallocx", "sdalloc"))
    return only((k for tok, k in pairs if tok in sym), "role "+sym)


def emit(start, body, fields):
    buf = bytearray(body)
    for field in fields:
        k, ty, add = field["offset"], field["kind"], field["addend"]
        val = int(field["destination"], 16)
        disp = val if ty == 22 else val+add if ty == 23 else val+add-start-k
        field["signed"] = disp
        pack_into("<i", buf, k, disp)
    return bytes(buf)


def dynamic(elf, section, kind, symbol):
    s = elf.secs[section]
    table = elf.data[s["offset"]:s["offset"]+s["size"]]
    dyn = [n for n, *_ in elf._symtab(".dynsym", ".dynstr")]
    return only((a for a, info, add in iter_unpack("<QQq", table)
                 if info & 0xffffffff == kind and not add and dyn[info >> 32] == symbol), symbol)


def users(elf, targets):
    # All direct near call/jump opcodes in .text. Validate candidate sites by
    # decoding linearly from the containing (non-held-out) FDE start.
    s = elf.secs[".text"]
    text = memoryview(elf.data)[s["offset"]:s["offset"]+s["size"]]
    pcs = sorted(elf.fdes)
    rows, rejected, cache = defaultdict(list), [], {}
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for m in re.finditer(rb"[\xe8\xe9]", text[:-4]):
        off = m.start()
        pc = s["address"] + off
        dest = pc+5+unpack_from("<i", text, off+1)[0]
        if dest not in targets:
            continue
        idx = bisect_right(pcs, pc)-1
        a = pcs[idx]
        end = elf.fdes[a]["end"]
        if idx < 0 or pc+5 > end:
            rejected.append(dict(site=hex(pc), dest=hex(dest), reason="no containing FDE"))
            continue
        if a not in cache:
            ins = list(d.disasm_lite(elf.body(a, end-a), a))
            check(ins and ins[-1][0]+ins[-1][1] == end, "complete caller decode")
            cache[a] = {p: op for p, n, op, _ in ins if n == 5 and op in ("call", "jmp")}
        if pc not in cache[a]:
            rejected.append(dict(site=hex(pc), dest=hex(dest), reason="not a direct branch"))
            continue
        rows[dest].append(dict(start=hex(a), site=hex(pc), op=cache[a][pc]))
    return rows, rejected


class Graph:
    def __init__(self, elf, src):
        self.elf, self.src = elf, src
        check(set(START.values()).isdisjoint(elf.fdes), "root redaction")
        self.plan = dict(shapes={}, inputs=[], table={}, bindings={}, alternatives={},
                         root_relocations={}, cleanup={}, descriptors={}, got={})
        self.as_role = {}
        self.matches = {}
        self.choices = defaultdict(set)
        self.values = {}
        self.signatures = {}
        self.memo = {}
        self.decode = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decode.detail = True

    def candidates(self):
        bysize = defaultdict(list)
        for addr, fde in self.elf.fdes.items():
            bysize[fde["end"]-addr].append(addr)
        for key, fn in self.src["templates"].items():
            body = prepare(fn)
            n = len(body)
            offsets = sorted(k for k, *_ in fn["fields"])
            good = []
            for a in sorted(bysize[n]):
                test = bytearray(self.elf.body(a, n))
                for k in offsets:
                    test[k:k+4] = bytes(4)
                if body == test:
                    good.append(a)
            check(good, "disjoint compiler matches for "+key)
            self.matches[key] = good
            self.plan["shapes"][key] = dict(size=n, unlinked_sha256=sha(raw(fn)), offsets=offsets,
                                             fdes_of_size=len(bysize[n]), compatible=list(map(hex, good)))
            self.signatures[key] = {k: (ty, add) for k, ty, add, _ in fn["fields"]}
            if len(good) == 1:
                self.as_role[key] = good[0]

    def bind(self, key, value):
        check(self.values.setdefault(key, value) == value, "inconsistent "+key)
        if key in self.matches:
            check(value in self.matches[key], "disagreeing section "+key)
        return value

    def edge(self, key, off, role, addr=None, accepted=True):
        if addr is None:
            addr = self.as_role[key]
        check(addr in self.matches[key] and off in self.signatures[key], "disjoint compiler field "+key)
        ty, add = self.signatures[key][off]
        imm = unpack_from("<i", self.elf.body(addr+off, 4))[0]
        val = imm if ty == 22 else imm-add if ty == 23 else addr+off+imm-add
        self.plan["inputs"].append(dict(peer=key, start=hex(addr), offset=off, kind=ty, addend=add,
                                         signed=imm, role=role, value=hex(val), bind=accepted))
        if accepted:
            self.bind(role, val)
        return val

    def task_table(self):
        vtable = self.edge("factory", 196, "vtable")
        p = self.elf._offset(".data.rel.ro", vtable)
        tail = unpack_from("<3Q", self.elf.data, p+56)
        check(tail == (1056, 32, 48), "trailer, scheduler and id")
        roles = ("point", "schedule", "dealloc", "output", "join", "abort", "shutdown")
        check(len(self.src["table"]) == len(roles), "task slots")
        slots = []
        for i, (role, record) in enumerate(zip(roles, self.src["table"], strict=True)):
            check([record[k] for k in ("offset", "kind", "addend")] == [i*8, 1, 0], "task pointer")
            addr = vtable+i*8
            target = int(self.elf.slots[addr], 16)
            self.bind(role, target)
            check(target in self.elf.fdes or (role == "join" and target == START[role]), "task function")
            self.as_role[role] = target
            slots.append(dict(record, slot=hex(addr), target=hex(target)))
        self.plan["table"] = dict(address=hex(vtable), slots=slots, offsets=list(tail))
        links = dict(point=dict(cancel=[188], complete=[1179], cell=[201], result=[1289],
                                stage=[840, 1109, 1250]),
                     shutdown=dict(cancel=[92], complete=[107], cell=[115]),
                     parent=dict(poll=[284, 336]), stage=dict(result=[179]), cell=dict(stage=[37, 120]),
                     output=dict(result=[194], stage=[357]), dealloc=dict(cell=[8]),
                     abort=dict(cell=[43]), factory=dict(cell=[713]))
        direct = []
        for source, items in links.items():
            for role, offsets in items.items():
                for k in offsets:
                    x = self.edge(source, k, role)
                    if role in START:
                        check(x == START[role], "root inbound link")
                        a = self.as_role[source]
                        ins = self.instruction(a, k)
                        check(ins.mnemonic in ("call", "jmp") and ins.operands[0].imm == x, "direct inbound")
                        if source in ("point", "parent"):
                            direct.append((hex(a), hex(ins.address), hex(a+k), ins.mnemonic, hex(x)))
        with EDGES.open() as f:
            prior = [(r["start"], r["pc"], r["field"], r["instruction"], r["target"])
                     for r in csv.DictReader(f, delimiter="\t") if r["lane"] == "dependency" and
                     r["target"] in set(map(hex, START.values())) and r["mode"] == "branch" and
                     r["destination"] == ".text" and r["address"] == r["target"] and
                     r["binding"] == r["slot"] == "-"]
        check(sorted(prior) == sorted(direct) and len(prior) == 4, "Storage caller corroboration")
        self.plan["direct_storage_edges"] = prior

    def instruction(self, start, k):
        if start not in self.memo:
            n = self.elf.fdes[start]["end"]-start
            code = list(self.decode.disasm(self.elf.body(start, n), start))
            check(code and code[-1].address + code[-1].size == start+n, "complete disassembly")
            self.memo[start] = {i.address+i.imm_offset-start: i for i in code if i.imm_size == 4}
        return self.memo[start][k]

    def runtime(self):
        point = dict(runtime_tls=[136, 340, 462, 794, 854, 898, 1640],
                     destroy=[324, 446, 778, 882, 1070, 1153], register=[333, 455, 787, 891, 1079, 1162],
                     sdalloc=[237, 643, 1471, 1547], panic=[262, 287], panic_fmt=[312],
                     memcpy=[620, 721, 954, 1032, 1131, 1355], cleanup=[1226, 1300, 1306, 1330, 1525, 1671, 1677],
                     task_id_guard=[1276, 1366, 1574], catch=[1375, 1592], global_count=[1382, 1602],
                     local_count=[1398, 1409, 1615, 1623], resume=[1555])
        symbols = {k: s for k, _, _, s in self.src["templates"]["point"]["fields"]}
        for role, offsets in point.items():
            for k in offsets:
                check(resolve(symbols[k]) == role, "point field role")
                self.edge("point", k, role)
        for key, peers in (("join", ("join_peer", "join_others")), ("complete", ("complete_peer",))):
            fn = self.src["functions"][key]
            for other in peers:
                check({k: (ty, add) for k, ty, add, _ in fn["fields"]} == self.signatures[other],
                      "common compiler layout "+other)
                for a in self.matches[other]:
                    for k, _, _, sym in fn["fields"]:
                        role = sym if sym in self.src["descriptors"] else resolve(sym)
                        same = role not in ("cell", "stage")
                        dest = self.edge(other, k, role, a, same)
                        if not same:
                            check(dest != self.values[role] and dest in self.elf.fdes, "different typed helper")
                            self.choices[role].add(dest)
        check(self.values["destroy"] in self.elf.fdes, "TLS destructor")
        check(self.values["memcpy"] == dynamic(self.elf, ".rela.dyn", 6, "memcpy"), "dynamic memcpy")
        p = self.elf._offset(".plt", self.values["resume"])
        check(self.elf.data[p:p+2] == b"\xff\x25", "unwind PLT")
        slot = self.values["resume"]+6+unpack_from("<i", self.elf.data, p+2)[0]
        check(slot == dynamic(self.elf, ".rela.plt", 7, "_Unwind_Resume"), "unwind JUMP_SLOT")
        self.plan["unwind_slot"] = hex(slot)
        for role in ("register", "sdalloc", "panic", "panic_fmt", "cleanup", "display", "task_id_guard",
                     "catch", "global_count", "memcpy"):
            ptr = self.values[role]
            self.elf._offset(".got", ptr)
            if role == "memcpy":
                target = "memcpy"
            else:
                target = self.elf.slots[ptr]
                if role == "global_count":
                    self.elf._offset(".bss", int(target, 16))
                else:
                    check(int(target, 16) in self.elf.fdes, "GOT FDE "+role)
            self.plan["got"][role] = dict(address=hex(ptr), target=target)
        self.choices["runtime_tls"].add(self.values["local_count"])
        self.choices["local_count"].add(self.values["runtime_tls"])

    def descriptors(self):
        info = self.plan["descriptors"]
        for sym, obj in self.src["descriptors"].items():
            addr = self.values[sym]
            if "path" not in obj:
                data = raw(obj)
                p = self.elf._offset(".rodata", addr)
                check(len(data) > 0 and self.elf.data[p:p+len(data)] == data, "compiler literal")
                info[sym] = dict(address=hex(addr), length=len(data), sha256=sha(data))
                continue
            p = self.elf._offset(".data.rel.ro", addr)
            n, line, col = unpack_from("<QII", self.elf.data, p+8)
            ptr = int(self.elf.slots[addr], 16)
            path = self.elf._offset(".rodata", ptr)
            data = self.elf.data[path:path+n]
            file = Path("src/runtime/task") / Path(obj["path"]).name
            suffix = "/"+str(file)
            check(data.endswith(suffix.encode()) and obj["path"].endswith(suffix) and
                  (line, col) == (obj["line"], obj["column"]), "Location suffix, line and column")
            code = (TOKIO/file).read_text().splitlines()[line-1]
            options = [j for j, text in enumerate((OLD/file).read_text().splitlines(), 1) if text == code]
            check(options, "line content in older release")
            info[sym] = dict(address=hex(addr), suffix=suffix, line=line, column=col, path_pointer=hex(ptr),
                             path_sha256=sha(data), path_size=n, same_line_in_1_52_3=options)
        old = [r for r in info.values() if "line" in r]
        check(len(old) == 8 and sum(r["line"] in r["same_line_in_1_52_3"] for r in old) == 3,
              "Location evidence")
        # Other literals and same-file Locations are credible wrong bindings.
        for a, v in info.items():
            self.choices[a].update(self.values[b] for b, w in info.items()
                                   if a != b and v.get("suffix") == w.get("suffix"))

    def result(self):
        a = self.values["result"]
        check(self.elf.fdes[a]["end"] == a+792, "inner Result span")
        self.plan["result_children"] = []
        for name, offsets in dict(block=[96, 653], receipt=[142, 701], system=[197],
                                  tree=[425], slice=[456, 467, 544], receipts=[665],
                                  systems=[753], map=[768]).items():
            for k in offsets:
                ins = self.instruction(a, k)
                check(ins.mnemonic == "call" and ins.bytes[0] == 0xe8, "Result child")
                x = ins.operands[0].imm
                same = name in ("receipt", "system", "tree", "slice")
                if same:
                    self.bind(name, x)
                else:
                    self.choices[name].add(x)
                self.plan["result_children"].append(dict(offset=k, name=name, dest=hex(x), bind=same,
                                                         size=self.elf.fdes[x]["end"]-x))

    def block(self):
        carriers = dict(context=[0x15a, 0x3b9], archive=[0xce, 0x2e1], option=[0x3c, 0x4e],
                        owner=[0x2c, 0x3e], cache=[0x7d, 0x8f])
        valid = set(self.matches["block"])
        for peer, offsets in carriers.items():
            common = set()
            for a in self.matches[peer]:
                dests = {self.edge(peer, k, "block", a, False) for k in offsets}
                if len(dests) == 1:
                    common.update(dests)
            valid &= common
        self.bind("block", only(valid, "BlockBody shared by five carriers"))
        check(self.values["block"] == min(self.matches["block"], key=lambda v: abs(v-START["poll"])),
              "BlockBody locality check")

    def cleanup(self):
        loc = dict(receipts=dict(receipt=[46, 142]), systems=dict(system=[8]),
                   map=dict(tree=[150], slice=[186, 197, 259]))
        valid = {}
        for name, items in loc.items():
            valid[name] = []
            for a in self.matches[name]:
                agree = [self.edge(name, off, role, a, False) == self.values[role]
                         for role, offsets in items.items() for off in offsets]
                if all(agree):
                    valid[name].append(a)
            check(len(valid[name]) == 7, "typed cleanup candidates "+name)
        refs, rejected = users(self.elf, {a for group in valid.values() for a in group})
        self.plan["rejected_sites"] = rejected
        for name, group in valid.items():
            selected = only((x for x in group if not refs[x]), "otherwise unreferenced "+name)
            nearest = min(group, key=lambda v: abs(v-START["poll"]))
            check(nearest == selected and self.choices[name] <= set(group) - {selected}, "locality corroboration")
            self.bind(name, selected)
            self.plan["cleanup"][name] = dict(nearest=hex(nearest), sole_without_direct_user=hex(selected),
                                               external_users={hex(a): refs[a] for a in group})
        for name in ("block", "receipt", "tree", "slice", "receipts", "systems", "map"):
            self.choices[name].update(set(self.matches[name]) - {self.values[name]})

    def build(self, name):
        poll = {183: "block", 771: "block", 222: "receipt", 813: "receipt", 277: "system",
                505: "tree", 539: "slice", 550: "slice", 617: "slice", 783: "receipts",
                865: "systems", 880: "map"}
        obj = self.src["functions"][name]
        rows = []
        by_symbol = {}
        for off, ty, add, sym in obj["fields"]:
            role = poll.get(off) if name == "poll" else None
            if not role:
                role = sym if sym in self.src["descriptors"] else resolve(sym)
            check(by_symbol.setdefault(sym, role) == role, "function-local symbol consistency")
            rows.append(dict(offset=off, kind=ty, addend=add, role=role, symbol=sym,
                             destination=hex(self.values[role])))
        self.plan["root_relocations"][name] = rows
        return emit(START[name], prepare(obj), rows)

    def run(self):
        self.candidates()
        self.task_table()
        self.runtime()
        self.descriptors()
        self.result()
        self.block()
        self.cleanup()
        outputs = {name: self.build(name) for name in START}
        self.plan["bindings"] = {name: hex(value) for name, value in self.values.items()}
        self.plan["alternatives"] = {k: list(map(hex, sorted(v))) for k, v in self.choices.items() if v}
        return outputs, self.plan
