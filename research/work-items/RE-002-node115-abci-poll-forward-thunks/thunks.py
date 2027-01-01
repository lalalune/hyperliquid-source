"""Register node 115 Future::poll forwarding thunks (jmp rel32, 5 bytes) against a rustc 1.95.0 compiled stand-in.

build OBJECT   extract the compiled <Outer as Future>::poll thunk from the object made by build.sh and run the census
register       write the windows of records.json into the abci-p01 shard and pin records.json and bodies.bin
verify         recheck every committed record (destination, vtable slot, no other window on its extent), bodies.bin,
               records.json and the shard rows against the authenticated node; the census stats are those of the build
               run and change as other windows are registered, so verify does not rerun the census

Census: every 5-byte .eh_frame FDE in .text whose extent no registered node115 window (outside this packet) covers.
A candidate is selected only when
  1. its bytes are e9 rel32 and the jmp lands on the exact start of a registered window whose label names a
     Future::poll implementation: mangled ...Future$GT$4poll17h..., demangled "as core::future::future::Future>::poll",
     or a legacy-mangled impl component cut short by the label (registry labels are truncated) whose declared length
     equals the length of "_<head> as core::future::future::Future>" exactly (core::future::Future has one method, poll);
  2. exactly one R_X86_64_RELATIVE slot S holds the thunk address, S-24 is an R_X86_64_RELATIVE slot (the drop
     entry of a dyn Future vtable), and the words at S-16 and S-8 carry no relocation and read as a size and an
     alignment (alignment a power of two up to 4096, size a non-zero multiple of it): S is the poll slot, the
     first method after drop, size and align.
The stand-in th.rs polls a private future through a newtype that only projects the pin; rustc emits that poll
as a 5-byte jmp with one R_X86_64_PLT32 relocation to the inner poll. Only the opcode byte is compared raw; the
displacement is the relocation field, whose value is decoded from the target and checked to reach the
registered destination window. The wrapper types in the node are not identified.
"""
import bisect, hashlib, importlib.util, io, json, re, struct, sys
from collections import Counter
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = "research/work-items/RE-002-node115-abci-poll-forward-thunks"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/abci-p01.json"
PREFIX = "node115-abci-pollfwd-"
KEYS = ("Future$GT$4poll17h", "as core::future::future::Future>::poll")
_spec = importlib.util.spec_from_file_location("trt_prev", ROOT / "research/work-items/RE-002-i3929-tokio-raw-vtable-thunks/census.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
sha = lambda b: hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert sha(data) == TARGET
        self.data, elf = data, ELFFile(io.BytesIO(data))
        t = elf.get_section_by_name(".text")
        self.base, self.text = t["sh_addr"], data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]
        self.segs = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.slots, self.relative, self.relocated = {}, set(), set()
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            self.relocated.add(r["r_offset"])
            if r["r_info_type"] == 8:
                self.relative.add(r["r_offset"])
                self.slots.setdefault(r["r_addend"], []).append(r["r_offset"])
        _, _, fdes, _ = T.C.load_node115_elf(data)
        self.fdes = sorted((f["start"], f["end"]) for f in fdes if f["section"] == ".text")

    def code(self, a, n):
        return self.text[a - self.base:a - self.base + n]

    def word(self, va):
        for v, size, off in self.segs:
            if v <= va and va + 8 <= v + size:
                return struct.unpack("<Q", self.data[off + va - v:off + va - v + 8])[0]
        raise KeyError(hex(va))


def windows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = []
    for p in ["research/byte-windows.json"] + reg["shards"]:
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115" and not w["id"].startswith(PREFIX):
                out.append(w)
    return out


TRAIT = "$u20$as$u20$"
FUT = "core..future..future..Future$GT$"


def poll_label(label):
    if any(k in label for k in KEYS):
        return True
    for m in re.finditer(r"_ZN([0-9]+)(_[$]LT[$][0-9A-Za-z_$.]*)", label):
        n, comp = int(m.group(1)), m.group(2)
        i = comp.find(TRAIT)
        if i < 0:
            continue
        head = i + len(TRAIT)
        tail = comp[head:]
        full = head + len(FUT) == n and FUT.startswith(tail[:len(FUT)])
        if full and (len(comp) < n or comp[n:].startswith("4poll")):
            return True
    return False


def examine(n, by_start, a):
    body = n.code(a, 5)
    if body[0] != 0xE9:
        return None, "not a jmp rel32"
    dest = a + 5 + struct.unpack("<i", body[1:])[0]
    w = by_start.get(dest)
    if w is None:
        return None, "destination unregistered"
    if not poll_label(w["label"]):
        return None, "destination is not a registered Future::poll window"
    slots = n.slots.get(a, [])
    if len(slots) != 1:
        return None, "thunk address held by %d RELATIVE slots" % len(slots)
    s = slots[0]
    size, align = n.word(s - 16), n.word(s - 8)
    ok = (s - 24 in n.relative and s - 16 not in n.relocated and s - 8 not in n.relocated
          and 0 < align <= 4096 and align & (align - 1) == 0 and size > 0 and size % align == 0)
    if not ok:
        return None, "slot is not the poll entry of a dyn Future vtable"
    return dict(start=a, end=a + 5, dest=dest, dest_id=w["id"], dest_label=w["label"], component=w.get("component"),
                dependency=w.get("dependency"), slot=s, vtable=s - 24, size=size, align=align), None


def census(n):
    ws = windows()
    occ = sorted((w["start"], w["end"]) for w in ws)
    starts = [x for x, _ in occ]
    by_start = {w["start"]: w for w in ws}

    def busy(s, e):
        i = bisect.bisect_right(starts, s) - 1
        return (i >= 0 and occ[i][1] > s) or (i + 1 < len(occ) and occ[i + 1][0] < e)

    st, recs, rej = Counter(), [], []
    for s, e in n.fdes:
        if e - s != 5 or busy(s, e):
            continue
        st["unregistered_5b_fde"] += 1
        rec, why = examine(n, by_start, s)
        if rec is None:
            st["rejected: " + why] += 1
            if why.startswith("thunk") or why.startswith("slot"):
                rej.append(dict(start=s, reason=why))
            continue
        st["accepted"] += 1
        recs.append(rec)
    return recs, rej, st


def build(obj):
    elf = ELFFile(open(obj, "rb"))
    (s,) = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "$LT$th..Outer$u20$as$u20$core..future..future..Future$GT$4poll" in s.name]
    sec = elf.get_section(s["st_shndx"])
    body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
    rela = elf.get_section_by_name(".rela" + sec.name)
    symtab = elf.get_section(rela["sh_link"])
    relocs = [dict(offset=r["r_offset"] - s["st_value"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=symtab.get_symbol(r["r_info_sym"]).name or elf.get_section(symtab.get_symbol(r["r_info_sym"])["st_shndx"]).name)
              for r in rela.iter_relocations()]
    assert len(body) == 5 and body[0] == 0xE9 and [(x["offset"], x["kind"]) for x in relocs] == [(1, 4)], (body, relocs)
    assert "$LT$th..Inner$u20$as$u20$core..future..future..Future$GT$4poll" in relocs[0]["symbol"]
    (HERE / "bodies.bin").write_bytes(body)
    n = Node()
    recs, rej, st = census(n)
    for r in recs:
        r.update(harness_symbol=s.name, source_offset=0, source_body_sha256=sha(body),
                 target_body_sha256=sha(n.code(r["start"], 5)), relocations=relocs)
    doc = dict(target_sha256=TARGET, bodies_sha256=sha(body), stats=dict(st), records=recs, rejected=rej)
    (HERE / "records.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))
    report(doc)


def report(doc):
    for r in doc["records"]:
        print("0x%x jmp 0x%x (%s); vtable 0x%x poll slot 0x%x size %d align %d" % (
            r["start"], r["dest"], r["dest_id"], r["vtable"], r["slot"], r["size"], r["align"]))
    for x in doc["rejected"]:
        print("0x%x rejected: %s" % (x["start"], x["reason"]))
    print(json.dumps(doc["stats"], sort_keys=True))
    print(len(doc["records"]), "windows,", 5 * len(doc["records"]), "bytes, relocation-qualified,", len(doc["records"]), "raw-equal bytes")


def delta(doc):
    out = []
    for i, r in enumerate(doc["records"]):
        out.append({"id": PREFIX + format(r["start"], "x"),
                    "label": ("Future::poll forwarding thunk (poll slot of the dyn Future vtable at %#x, size %d, align %d): "
                              "tail jump to %#x, registered as %s" % (r["vtable"], r["size"], r["align"], r["dest"], r["dest_label"][:160])),
                    "component": r["component"], "dependency": r["dependency"], "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": PACKET + "/bodies.bin", "encoding": "binary", "offset": 0, "length": 5,
                               "body_sha256": r["source_body_sha256"]},
                    "source_kind": "compiled stand-in",
                    "boundary_basis": ("Complete 5-byte .eh_frame .text FDE compared with the rustc 1.95.0 newtype Future::poll "
                                       "forwarder of th.rs; the PLT32 destination is a registered Future::poll window and the "
                                       "thunk sits in the poll slot of a dyn Future vtable"),
                    "evidence": PACKET + "/records.json",
                    "relocations": {"path": PACKET + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def register():
    data = (HERE / "records.json").read_bytes()
    idx = ROOT / "research/byte-windows.json"
    reg = json.loads(idx.read_bytes())
    sh = json.loads((ROOT / SHARD).read_bytes())
    sh["windows"] = [w for w in sh["windows"] if not w["id"].startswith(PREFIX)] + delta(json.loads(data))
    reg["evidence_sha256"][PACKET + "/records.json"] = sha(data)
    reg["evidence_sha256"][PACKET + "/bodies.bin"] = sha((HERE / "bodies.bin").read_bytes())
    for p, v in ((idx, reg), (ROOT / SHARD, sh)):
        p.write_text(json.dumps(v, separators=(",", ":"), sort_keys=True) + chr(10))


def verify():
    n = Node()
    body = (HERE / "bodies.bin").read_bytes()
    data = (HERE / "records.json").read_bytes()
    doc = json.loads(data)
    assert doc["target_sha256"] == TARGET and doc["bodies_sha256"] == sha(body) and body[0] == 0xE9 and len(body) == 5
    ws = windows()
    by_start = {w["start"]: w for w in ws}
    keys = ("start", "end", "dest", "dest_id", "slot", "vtable", "size", "align")
    for r in doc["records"]:
        rec, why = examine(n, by_start, r["start"])
        assert rec is not None and [rec[k] for k in keys] == [r[k] for k in keys], (hex(r["start"]), why)
        assert not any(w["start"] < r["end"] and r["start"] < w["end"] for w in ws), "covered by another window %#x" % r["start"]
    for r in doc["records"]:
        t = n.code(r["start"], 5)
        assert t[0] == body[0] and sha(t) == r["target_body_sha256"] and r["source_body_sha256"] == sha(body)
    reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    assert reg["evidence_sha256"].get(PACKET + "/records.json") == sha(data), "records pin"
    assert reg["evidence_sha256"].get(PACKET + "/bodies.bin") == sha(body), "bodies pin"
    assert SHARD in reg["shards"]
    mine = sorted((w for w in json.loads((ROOT / SHARD).read_bytes())["windows"] if w["id"].startswith(PREFIX)), key=lambda w: w["start"])
    assert mine == sorted(delta(doc), key=lambda w: w["start"]), "shard rows"
    report(doc)
    print("VERIFIED")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["build"]:
        build(a[1])
    elif a == ["register"]:
        register()
    else:
        verify()
