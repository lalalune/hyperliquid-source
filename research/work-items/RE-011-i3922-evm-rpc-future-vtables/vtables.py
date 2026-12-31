"""Boxed async-handler future vtables (drop, size, align, poll) read by the counted evm-rpc functions (issue 3922).

Static analysis only: the captured node 115 is read as data and never run.

  vtables.py --scan          list every uncovered 32-byte .data.rel.ro object read by a counted evm-rpc function with
                             RELATIVE words at +0 and +24 naming function starts, a size word and a power-of-two align
                             word, whose reader allocates exactly that size next to loading the vtable (consumer
                             check) and whose registered drop and poll windows are evm-rpc; writes target.json
  vtables.py --build DIR     write probe.rs with one sized, aligned Drop + Future type per (size, align), compile it
  vtables.py --objects DIR   read the 32-byte vtable sections of probe.o, write probe.bin and records.json
  vtables.py --verify        recheck records.json, probe.bin and the consumer checks against node 115
  vtables.py --register      register one data window per node vtable
"""
import argparse, hashlib, io, json, struct, subprocess, sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-011-i3922-evm-rpc-future-vtables"
SHARD = "research/data-windows/evm-rpc-future-vtables.json"
NL = chr(10)
H = chr(35)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "research/work-items/RE-011-i3922-evm-rpc-call-targets"))
import calltargets as ct


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = ct.ELF.read_bytes()
        if digest(self.data) != ct.decode.SHA:
            raise ValueError("target digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s["sh_addr"]]
        self.relative = {r["r_offset"]: r["r_addend"] for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}
        s = self.elf.get_section_by_name(".data.rel.ro")
        self.ro = (s["sh_addr"], s["sh_addr"] + s["sh_size"])

    def read(self, va, size):
        for s in self.sections:
            a = s["sh_addr"]
            if a <= va < a + s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                o = s["sh_offset"] + va - a
                return self.data[o:o + size]
        raise ValueError("unmapped " + hex(va))


def data_windows():
    out = []
    for path in sorted((ROOT / "research/data-windows").glob("*.json")):
        if path == ROOT / SHARD:
            continue
        for w in json.loads(path.read_text()).get("data_windows", []):
            if w.get("target", "node115") == "node115":
                out.append((w["address"], w["address"] + w["size"]))
    return out


def registry():
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    every = list(index.get("windows", []))
    for shard in index.get("shards", []):
        every += json.loads((ROOT / shard).read_text())["windows"]
    return {int(str(w["start"]), 0): w for w in every if w.get("target") == "node115"}


def shape(node, fns, va):
    """(drop, size, align, poll) when va holds a 4-word single-method vtable, else None."""
    rel = node.relative
    if va not in rel or va + 24 not in rel or va + 8 in rel or va + 16 in rel:
        return None
    size, align = struct.unpack("<QQ", node.read(va + 8, 16))
    if rel[va] not in fns or rel[va + 24] not in fns or not size or align & (align - 1) or align > 4096:
        return None
    if rel.get(va + 32) in fns:
        return None
    return rel[va], size, align, rel[va + 24]


def is_mov(i, reg, value):
    return (i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[0].type == X86_OP_REG
            and i.reg_name(i.operands[0].reg) == reg and i.operands[1].type == X86_OP_IMM and i.operands[1].imm == value)


def consumer(node, fns, user, va, size, align):
    """Reader check. The user function loads va with a RIP-relative lea; within the 16 instructions before it a
    mov edi, size is followed at once by a call (the allocator) and a mov edx, size (the copy length) follows the
    allocation; the function also holds an alloc-error site mov edi, align; mov esi, size. Returns the lea address."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(node.read(user, fns[user][1] - user), user))
    err = any(is_mov(i, "edi", align) and k + 1 < len(ins) and is_mov(ins[k + 1], "esi", size) for k, i in enumerate(ins))
    if not err:
        return None
    for k, i in enumerate(ins):
        if i.mnemonic != "lea" or i.operands[1].type != X86_OP_MEM or i.operands[1].mem.base != X86_REG_RIP:
            continue
        if i.address + i.size + i.operands[1].mem.disp != va:
            continue
        before = ins[max(0, k - 16):k]
        alloc = [j for j, b in enumerate(before) if is_mov(b, "edi", size) and j + 1 < len(before)
                 and before[j + 1].mnemonic == "call"]
        if alloc and any(is_mov(b, "edx", size) for b in before[alloc[-1]:]):
            return i.address
    return None


def scan():
    node = Node()
    fs = dict((f[0], f) for f in ct.decode.load())
    counted = ct.counted_set()
    reg = registry()
    wins = data_windows()
    lo, hi = node.ro
    users = {}
    for a in counted:
        for at, kind, to in fs[a][5]:
            if lo <= to < hi:
                users.setdefault(to, set()).add(a)
    rows, rejected, excluded = [], [], []
    for va in sorted(users):
        sh = shape(node, fs, va)
        if not sh or any(w[0] < va + 32 and va < w[1] for w in wins):
            continue
        drop, size, align, poll = sh
        ok = [(u, consumer(node, fs, u, va, size, align)) for u in sorted(users[va])]
        ok = [(u, h) for u, h in ok if h]
        row = dict(address=hex(va), drop=hex(drop), size=size, align=align, poll=hex(poll),
                   drop_window=(reg.get(drop) or {}).get("id", ""), poll_window=(reg.get(poll) or {}).get("id", ""),
                   readers=[dict(function=hex(u), lea=hex(h), window=(reg.get(u) or {}).get("id", "")) for u, h in ok],
                   target_body_sha256=digest(node.read(va, 32)))
        owners = {(reg.get(t) or {}).get("component", "evm-rpc") for t in (drop, poll)}
        if ok and owners != {"evm-rpc"}:
            excluded.append(dict(row, slot_components=sorted(owners)))
            continue
        (rows if ok else rejected).append(row)
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=ct.decode.SHA, records=rows, rejected=rejected, excluded=excluded),
                                                 indent=1, sort_keys=True) + NL)
    for r in rows:
        print(r["address"], "drop", r["drop"], r["drop_window"] or "-", "size", hex(r["size"]), "align", r["align"],
              "poll", r["poll"], r["poll_window"] or "-", "readers", " ".join(x["function"] for x in r["readers"]))
    for r in rejected:
        print("rejected (no reader allocates that size next to the vtable load)", r["address"], hex(r["size"]),
              r["align"], "drop", r["drop"], "slot3", r["poll"])
    for r in excluded:
        print("excluded (a registered slot window is not evm-rpc:", "/".join(r["slot_components"]) + ")", r["address"],
              "drop", r["drop"], r["drop_window"], "poll", r["poll"], r["poll_window"])
    print(len(rows), "evm-rpc vtables pass the consumer check;", len(excluded), "excluded by slot owner;",
          len(rejected), "rejected")


def probe_source(rows):
    shapes = sorted({(r["size"], r["align"]) for r in rows})
    life = chr(39) + "_"
    out = ["use core::future::Future;", "use core::pin::Pin;", "use core::task::{Context, Poll};"]
    for k, (size, align) in enumerate(shapes):
        out += [H + "[repr(C, align(%d))]" % align, "pub struct F%d(pub [u8; %d]);" % (k, size),
                "impl Drop for F%d { %s[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }" % (k, H),
                "impl Future for F%d { type Output = u8; %s[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<%s>) -> Poll<u8> { Poll::Ready(self.0[1]) } }" % (k, H, life),
                H + "[inline(never)] pub fn v%d(b: Box<F%d>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }" % (k, k)]
    return NL.join(out) + NL, shapes


def build(directory):
    rows = json.loads((HERE / "target.json").read_text())["records"]
    text, shapes = probe_source(rows)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "probe.rs").write_text(text)
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--crate-type", "lib", "--crate-name", "probe",
                    "-C", "opt-level=3", "-C", "codegen-units=1", "--emit", "obj", "-o", "probe.o", "probe.rs"],
                   cwd=directory, check=True)
    print("probe types", len(shapes))


def probe_vtables(directory):
    elf = ELFFile(io.BytesIO((directory / "probe.o").read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    found = {}
    for rela in elf.iter_sections():
        if rela["sh_type"] != "SHT_RELA":
            continue
        target = elf.get_section(rela["sh_info"])
        if not target.name.startswith(".data.rel.ro") or target["sh_size"] != 32:
            continue
        relocs = sorted(rela.iter_relocations(), key=lambda r: r["r_offset"])
        if [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in relocs] != [(0, 1, 0), (24, 1, 0)]:
            continue
        syms = [symtab.get_symbol(r["r_info_sym"]) for r in relocs]
        names = [y.name or elf.get_section(y["st_shndx"]).name for y in syms]
        if "drop_in_place" not in names[0] or "poll" not in names[1]:
            continue
        body = target.data()
        size, align = struct.unpack("<QQ", body[8:24])
        if (size, align) in found:
            raise ValueError("two probe vtables for %r" % ((size, align),))
        found[(size, align)] = (body, target.name, names)
    return found


def objects(directory):
    doc = json.loads((HERE / "target.json").read_text())
    found = probe_vtables(directory)
    blob, keys = b"", {}
    for key in sorted(found):
        keys[key] = len(blob)
        blob += found[key][0]
    rows = []
    for r in doc["records"]:
        key = (r["size"], r["align"])
        if key not in found:
            raise ValueError("probe lacks " + repr(key))
        rows.append(dict(r, source_offset=keys[key], source_body_sha256=digest(found[key][0]),
                         probe_section=found[key][1], probe_symbols=found[key][2],
                         relocations=[dict(offset=0, width=8, kind=8, addend=int(r["drop"], 16)),
                                      dict(offset=24, width=8, kind=8, addend=int(r["poll"], 16))]))
    (HERE / "probe.bin").write_bytes(blob)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=ct.decode.SHA, probe_sha256=digest(blob),
                                                       probe_vtables=len(found), records=rows), indent=1, sort_keys=True) + NL)
    print("probe vtable sections", len(found), "for", len(rows), "node vtables")


def verify():
    node = Node()
    fs = dict((f[0], f) for f in ct.decode.load())
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if digest(blob) != doc["probe_sha256"]:
        raise ValueError("probe.bin digest")
    equal = 0
    for r in doc["records"]:
        va = int(r["address"], 16)
        if shape(node, fs, va) != (int(r["drop"], 16), r["size"], r["align"], int(r["poll"], 16)):
            raise ValueError("shape " + r["address"])
        for x in r["readers"]:
            if consumer(node, fs, int(x["function"], 16), va, r["size"], r["align"]) != int(x["lea"], 16):
                raise ValueError("consumer " + r["address"] + " " + x["function"])
        target = node.read(va, 32)
        body = blob[r["source_offset"]:r["source_offset"] + 32]
        if digest(target) != r["target_body_sha256"] or digest(body) != r["source_body_sha256"]:
            raise ValueError("record " + r["address"])
        equal += body == target
        print(r["address"], 32, "B raw_equal", body == target, "size", hex(r["size"]), "align", r["align"],
              "drop", r["drop"], "poll", r["poll"], "readers", len(r["readers"]))
    bad = sum(consumer(node, fs, int(r["readers"][0]["function"], 16), int(r["address"], 16), r["size"] + 8,
                       r["align"]) is not None for r in doc["records"])
    print("control: the consumer check with size + 8 accepts", bad, "of", len(doc["records"]), "readers")
    print(equal, "of", len(doc["records"]), "vtables raw-equal,", 32 * len(doc["records"]), "B")
    return equal, len(doc["records"]), bad


def register():
    doc = json.loads((HERE / "records.json").read_text())
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id=f"node115-evm-rpc-future-vtable-{va:x}", target="node115", component="evm-rpc",
            label="boxed async handler future vtable, poll %s, size %#x, align %d (%#x)" % (r["poll"], r["size"], r["align"], va),
            section=".data.rel.ro", address=va, size=32, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=32,
                        body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 probe.o vtable of a Drop + Future type with the node 115 size and align (read from node 115 and checked against the allocation in the reader); drop and poll words are zero-filled R_X86_64_RELATIVE slots whose addends are node 115 .rela.dyn values",
            boundary_basis="32-byte single-method vtable (drop_in_place, size, align, poll); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":"), sort_keys=True) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "records.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print("registered", len(windows), "data windows", 32 * len(windows), "B")


def main():
    p = argparse.ArgumentParser()
    m = p.add_mutually_exclusive_group(required=True)
    m.add_argument("--scan", action="store_true")
    m.add_argument("--build", type=Path)
    m.add_argument("--objects", type=Path)
    m.add_argument("--verify", action="store_true")
    m.add_argument("--register", action="store_true")
    a = p.parse_args()
    if a.scan:
        return scan()
    if a.build:
        return build(a.build.resolve())
    if a.objects:
        return objects(a.objects.resolve())
    if a.register:
        return register()
    verify()


if __name__ == "__main__":
    main()
