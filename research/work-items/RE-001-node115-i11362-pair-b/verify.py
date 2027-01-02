"""RE-001 #11362. Static only, from repository root. Python 3 + Capstone 5."""
import bisect
import csv
import gzip
import hashlib
import json
import mmap
import re
import struct
import sys
from pathlib import Path

import capstone

if not __debug__:
    sys.exit("Assertions required")
sys.path.insert(0, "tools")
from fde_extents import parse_cie

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
if not (hashlib.sha256(elf).hexdigest() == SHA):
    raise AssertionError()
print("RE-001-node115-i11362-pair-b", SHA)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
prior = Path("research/work-items/RE-001-node115-function-owners")
vote, wrapper = "VoteEthDepositAction", "L1ValidatorVoteBridgeDepositAction"
keys = ["user", "usd", "ethId"]
# Payload decoder -> (wrapper decoder, byte-key visitor, expecting visitor).
groups = {
    0x2011090: (0x2023b70, 0x288a660, 0x292dd50),
    0x20baff0: (0x208e6d0, 0x288a550, 0x292dd50),
    0x39efd10: (0x39b4100, 0x46954e0, 0x4692c80),
    0x3a85fe0: (0x3a93c80, 0x46953d0, 0x4692c80),
    0x572ce20: (0x5719290, 0x58d9a00, 0x5942670),
}
outer, fields, expected = map(set, zip(*groups.values()))
with (prior / "payload-evidence.tsv").open() as f:
    rows = {r["type"]: r for r in csv.DictReader(f, delimiter="\t")}
callers = lambda name: set(int(a, 16) for a in rows[name]["direct_callers_of_decoders"].split())
roots = callers(wrapper)
if not (len(roots) == 13 and callers(vote) == roots | outer):
    raise AssertionError()
if not (rows[vote]["result"] == "payload-part" and rows[wrapper]["result"] == "payload"):
    raise AssertionError()
writer = 0x36b1600
arms = {45: (vote, keys, 0x46cc8b0), 83: (wrapper, ["action"], 0x421cde0)}
focus = groups.keys() | fields | expected
starts = focus | roots | outer | {writer, 0x46cc8b0, 0x421cde0}
with gzip.open(prior / "owners.tsv.gz", "rt") as f:
    old = {int(r[0], 16): r for r in csv.reader(f, delimiter="\t")
           if r[0].startswith("0x") and int(r[0], 16) in starts}

# Resolve only the requested FDEs. Header entries are data-relative, FDE PCs PC-relative.
h = 0xb9ea40
if not (elf[h:h+4] == bytes.fromhex("011b033b")):
    raise AssertionError()
i32 = lambda p: struct.unpack_from("<i", elf, p)[0]
index = range(i32(h+8))
def frame(s):
    k = bisect.bisect_left(index, s, key=lambda n: h + i32(h+12+8*n))
    if not (h + i32(h+12+8*k) == s):
        raise AssertionError()
    p = h + i32(h+16+8*k)
    cie = p + 4 - i32(p+4)
    if not (0xca6ed8 <= cie < p < 0x1418254 and i32(cie+4) == 0):
        raise AssertionError()
    if not (parse_cie(elf, cie, cie+8, cie+4+i32(cie), 0, 0)["fde_encoding"] == 0x1b):
        raise AssertionError()
    if not (p + 8 + i32(p+8) == s and i32(p+12) > 0):
        raise AssertionError()
    end = s + i32(p+12)
    if not (0x1419300 <= s < end <= 0x63f0a00 and end == int(old[s][1], 16)):
        raise AssertionError()
    return p, end

def registry():
    with open("research/byte-windows.json") as f:
        root = json.load(f)
    if not (root["targets"]["node115"]["sha256"] == SHA):
        raise AssertionError()
    yield from root["windows"]
    for path in root["shards"]:
        with open(path) as f:
            yield from json.load(f)["windows"]

win, code = {}, {}
for w in registry():
    if w["target"] == "node115" and w["start"] in starts:
        if not (w["start"] not in win):
            raise AssertionError()
        win[w["start"]] = w
if not (focus <= win.keys()):
    raise AssertionError()
for s in sorted(starts):
    p, end = frame(s)
    raw = elf[s-4096:end-4096]
    digest = hashlib.sha256(raw).hexdigest()
    ins = code[s] = list(md.disasm_lite(raw, s))
    if not (ins and ins[-1][0]+ins[-1][1] == end):
        raise AssertionError()
    w = win.get(s, {})
    if w:
        if not (w["end"] == end and w["target_body_sha256"] == digest):
            raise AssertionError()
    print("FDE", hex(s), hex(end), hex(p), elf[p:p+16].hex(), digest,
          w.get("id", "-"), w.get("component", "-"), w.get("dependency", "-"))

def raw_ins(i):
    a, size = i[:2]
    return elf[a-4096:a-4096+size]

def trace(label, block):
    print(label, hex(block[0][0]), b"".join(map(raw_ins, block)).hex())

def ref(i):
    if not (i[2] == "lea" and "rip" in i[3]):
        raise AssertionError()
    return i[0] + i[1] + i32(i[0]+i[1]-4100)

def refs(s, addr):
    return [i for i in code[s] if i[2] == "lea" and "rip" in i[3] and ref(i) == addr]

def calls(s, dest):
    return [i for i in code[s] if i[2:] == ("call", hex(dest))]

def only(seq):
    value, = seq
    return value

rel = {p: (a, off) for off in range(0x6be8, 0x16a8b0, 24)
       for p, kind, a in [struct.unpack_from("<QQq", elf, off)] if kind == 8}

def string(p):
    a, off = rel[p]
    length, = struct.unpack_from("<Q", elf, p-8192+8)
    if not (0x430400 <= a < a+length <= 0xb9ea40):
        raise AssertionError()
    data = elf[a:a+length]
    print("slice", hex(p), hex(off), elf[off:off+24].hex(), length, data.hex())
    return data.decode("ascii")

def slot(s, table, delta):
    va = table + delta
    if not (va in offsets[s]):
        raise AssertionError("not instruction boundary")
    return code[s][offsets[s][va]:][:32]

offsets = {s: {i[0]: n for n, i in enumerate(code[s])} for s in roots | {writer}}
def entry(s, t, tag):
    p = t + 4*tag
    b = slot(s, t, i32(p))
    print("slot", hex(s), hex(t), tag, hex(p), elf[p:p+4].hex(), hex(b[0][0]))
    return b

def check_arm(b, tag):
    name, names, _ = arms[tag]
    if not (b[0][3].startswith("rdx,") and b[1][3].startswith("r8,")):
        raise AssertionError()
    if not (b[4][2:] == ("mov", f"ecx, {len(name):#x}") and b[5][2:] == ("mov", f"r9d, {len(names)}")):
        raise AssertionError("arm lengths")
    if not (elf[ref(b[0]):ref(b[0])+len(name)] == name.encode()):
        raise AssertionError("type literal")
    if not (b[6][2] == "call" and raw_ins(b[6])[0] == 0xe8):
        raise AssertionError()
    return int(b[6][3], 16), ref(b[1])

tables, field_tables = {}, {}
for s in sorted(roots):
    ii = code[s]
    j = only(n for n, i in enumerate(ii) if i[2:] == ("jmp", "rax"))
    if not ([i[2:] for i in ii[j-2:j]] == [("movsxd", "rax, dword ptr [rcx + rax*4]"), ("add", "rax, rcx")]):
        raise AssertionError()
    if not (ii[j-3][3].startswith("rcx,")):
        raise AssertionError()
    trace("switch", ii[j-3:j+1])
    t = tables[s] = ref(ii[j-3])
    pair = []
    for tag, (name, names, _) in arms.items():
        b = entry(s, t, tag)
        dest, tab = check_arm(b, tag)
        if not (only(calls(s, dest)) == b[6]):
            raise AssertionError()
        if dest not in field_tables:
            if not ([string(tab+16*k) for k in range(len(names))] == names):
                raise AssertionError()
            field_tables[dest] = tab
        if not (field_tables[dest] == tab):
            raise AssertionError()
        stop = next(k for k, i in enumerate(b[7:], 7) if i[2] == "jmp" or i[2:] == ("mov", "qword ptr [rbx], rax"))
        if not ([i[2] for i in b[7:stop] if i[2].startswith("j")] == ["je"]):
            raise AssertionError()
        if not (any(i[2] == "cmp" and i[3].endswith("], 6") for i in b[7:stop])):
            raise AssertionError()
        if not (b[stop-1][2] == "mov" and b[stop-1][3].endswith(f", {tag+134:#x}")):
            raise AssertionError()
        trace("arm", b[:stop+1])
        print(name, hex(ref(b[0])), hex(tab), hex(b[6][0]), hex(dest), hex(b[stop-1][0]), b[stop-1][3])
        if s == 0x2bd6140:
            if not (b[stop][2:] == ("jmp", "0x2bd8373") and b[stop-1][3].startswith("eax,")):
                raise AssertionError()
        pair.append(dest)
    if not (groups[pair[0]][0] == pair[1]):
        raise AssertionError()
if not (field_tables.keys() == groups.keys() | outer):
    raise AssertionError()
store = code[0x2bd6140][offsets[0x2bd6140][0x2bd8373]]
if not (store[2:] == ("mov", "qword ptr [rbx], rax")):
    raise AssertionError()
trace("store", [store])

# Independent reverse direction. Serialize Action discriminant minus 134.
ii = code[writer]
if not (b"".join(map(raw_ins, ii[2:6])).hex() == "488b06482d86000000b914000000480f43c8"):
    raise AssertionError()
if not (b"".join(map(raw_ins, ii[8:11])).hex() == "48630c884801c1ffe1"):
    raise AssertionError()
trace("serialize", ii[:11])
for tag, strings in [(45, ["Action", "VoteEthDeposit", "type", vote]),
                     (83, ["Action", "L1ValidatorVoteBridgeDeposit", "type", "l1ValidatorVoteBridgeDeposit"])]:
    b = entry(writer, ref(ii[7]), tag)
    if not (b[0][2:] == ("add", "rsi, 8") and b[16] == only(calls(writer, arms[tag][2]))):
        raise AssertionError()
    trace("serialize-arm", b[:17])
    for k, name in enumerate(strings):
        a = ref(b[1+3*k])
        if not (elf[a:a+len(name)] == name.encode()):
            raise AssertionError()
        if not (b[3+3*k][2] == "mov" and int(b[3+3*k][3].split(", ")[1], 0) == len(name)):
            raise AssertionError()
        print("literal", hex(a), name)

def vtable(p, fn):
    if not (elf[p-8192:p-8192+24] == struct.pack("<QQQ", 0, 0, 1)):
        raise AssertionError()
    if not (rel[p+24][0] == fn):
        raise AssertionError("visitor relocation")

def byte_keys(ii):
    values = [int(op.split(", ")[1], 0) for _, _, mn, op in ii
              if mn == "cmp" and op.startswith("byte ptr [rsi")]
    if not (bytes(values) == b"userusdethId"):
        raise AssertionError("key bytes")
    results = [int(op.split(", ")[1], 0) for _, _, mn, op in ii
               if mn == "mov" and op.startswith("word ptr [rax], ")]
    if not (results in ([0, 256, 512], [9, 265, 521])):
        raise AssertionError()
    if not ([op for _, _, mn, op in ii if mn == "cmp" and op.startswith("rdx,")] == ["rdx, 3", "rdx, 4", "rdx, 5"]):
        raise AssertionError()

def edges(s, dest):
    hits = calls(s, dest)
    if not (len(hits) == 2):
        raise AssertionError()
    for i in hits:
        print("edge", hex(s), hex(i[0]), raw_ins(i).hex(), hex(dest))

for d, (parent, visitor, expect) in groups.items():
    edges(parent, d)
    edges(d, visitor)
    tab = field_tables[d]
    if not (len(refs(d, tab)) == 2):
        raise AssertionError()
    for x in refs(d, tab):
        trace("decoder-fields", [x])
    i = only(refs(visitor, tab))
    print("visitor-fields", hex(visitor), hex(i[0]), hex(tab))
    byte_keys(code[visitor])
    trace("visit_bytes", code[visitor])
    # The derive diagnostic and the Expected trait object are separate anchors.
    derive = only((ref(i) for i in code[d] if i[2] == "lea" and "rip" in i[3] and
                   ref(i) in rel and elf[rel[ref(i)][0]:rel[ref(i)][0]+27] == b"struct VoteEthDepositAction"))
    if not (string(derive) == "struct VoteEthDepositAction with 3 elements"):
        raise AssertionError()
    trace("derive", [only(refs(d, derive))])
    p = only(a for a, (fn, _) in rel.items() if fn == expect) - 24
    vtable(p, expect)
    off = rel[p+24][1]
    i = only(refs(d, p))
    k = code[d].index(i)
    print("vtable", hex(d), hex(p), elf[p-8192:p-8192+24].hex(), hex(off), elf[off:off+24].hex(), hex(expect))
    trace("pass-vtable", code[d][k:k+4])
    v = code[expect]
    if not (len(v) == 6 and v[4][2:] == ("mov", "edx, 0x1b") and v[5][2:] == ("jmp", "rax")):
        raise AssertionError()
    if not (elf[ref(v[3]):ref(v[3])+27] == b"struct VoteEthDepositAction"):
        raise AssertionError()
    print("visitor-literal", hex(ref(v[3])), elf[ref(v[3]):ref(v[3])+27].hex())
    trace("expecting", v)

# Exhaustive direct rel32 candidates into the 13 proposed bodies. Reconcile every
# byte-scan hit with a decoded instruction from the beginning of its caller FDE.
wanted = {(i[0], dst) for s in roots | outer | groups.keys() for dst in focus
          for i in calls(s, dst)}
found = set()
for hit in re.compile(b"[\xe8\xe9]").finditer(elf, 0x1418300, 0x63efa00-4):
    a = hit.start() + 4096
    target = a + 5 + i32(hit.start()+1)
    if target in focus:
        found.add((a, target))
if not (found == wanted and len(found) == 33):
    raise AssertionError((found-wanted, wanted-found))
print("rel32 reconciled", len(found))
print("PASS", len(starts), "FDEs", len(win), "registry hashes", 2*len(roots), "decoder arms", len(arms), "serializer arms")

def reject(name, check, reason):
    try:
        check()
    except AssertionError as err:
        if not (str(err) == reason):
            raise AssertionError()
        print("rejected", name, reason)
    else:
        raise AssertionError("accepted " + name)

root = 0x2bd6140
t = tables[root]
delta = i32(t+45*4)
reject("slot+1", lambda: slot(root, t, delta+1), "not instruction boundary")
direct = slot(root, t, delta)
nested = slot(root, t, i32(t+83*4))
reject("swapped-slot", lambda: check_arm(nested, 45), "arm lengths")
reject("wrong-literal", lambda: check_arm([nested[0]]+direct[1:], 45), "type literal")
reject("other-expecting", lambda: vtable(0x6427a08, 0x4692c80), "visitor relocation")
bad = bytearray(elf[0x288a660-4096:0x288a770-4096])
bad[0x18] ^= 1
reject("key-bit", lambda: byte_keys(list(md.disasm_lite(bad, 0x288a660))), "key bytes")

print("owner\tstart_va\tend_va\tbytes\trole\tprior_rule\tcomponent\tdependency\tproposed_component\twindow_id")
for s in sorted(focus):
    w = win[s]
    role = "decoder" if s in groups else "visit_bytes" if s in fields else "expecting"
    if not ((w["component"], w.get("dependency")) == (("foundation", "vendored-crates") if s in groups else ("bridge", None))):
        raise AssertionError()
    print("owner", hex(s), hex(w["end"]), w["end"]-s, role, old[s][6], w["component"],
          w.get("dependency", "-"), "action-wire", w["id"], sep="\t")
for label, addrs in [("visitors", fields|expected), ("decoders", groups), ("all", focus)]:
    print("PASS", label, len(addrs), "bytes", sum(win[s]["end"]-s for s in addrs))
