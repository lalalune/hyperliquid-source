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

EXPECTED_DECISIONS_EXACT = ['start_va\tend_va\tbytes\trole\tprior_rule\tcomponent\tdependency\tproposed_component\twindow_id', '0x2011090\t0x2012283\t4595\tdecoder\tregistered-symbol\tfoundation\tvendored-crates\taction-wire\tnode115-deps-wave-content-2011090', '0x20baff0\t0x20bbd61\t3441\tdecoder\tregistered-symbol\tfoundation\tvendored-crates\taction-wire\tnode115-deps-wave-content-20baff0', '0x288a550\t0x288a652\t258\tvisit_bytes\tregistered-claim\tbridge\t-\taction-wire\tnode115-fp-serde3-bridge-288a550', '0x288a660\t0x288a770\t272\tvisit_bytes\tregistered-claim\tbridge\t-\taction-wire\tnode115-fp-serde2-bridge-288a660', '0x292dd50\t0x292dd69\t25\texpecting\ttype-unsettled\tbridge\t-\taction-wire\tnode115-fp-w3-exp-166-struct-voteethdepositaction-292dd50', '0x39efd10\t0x39f0f03\t4595\tdecoder\tregistered-symbol\tfoundation\tvendored-crates\taction-wire\tnode115-deps-wave-content-39efd10', '0x3a85fe0\t0x3a86d51\t3441\tdecoder\tregistered-symbol\tfoundation\tvendored-crates\taction-wire\tnode115-deps-wave-content-3a85fe0', '0x4692c80\t0x4692c99\t25\texpecting\ttype-unsettled\tbridge\t-\taction-wire\tnode115-fp-w3-exp-166-struct-voteethdepositaction-4692c80', '0x46953d0\t0x46954d2\t258\tvisit_bytes\tregistered-claim\tbridge\t-\taction-wire\tnode115-fp-serde3-bridge-46953d0', '0x46954e0\t0x46955f0\t272\tvisit_bytes\tregistered-claim\tbridge\t-\taction-wire\tnode115-fp-serde2-bridge-46954e0', '0x572ce20\t0x572e013\t4595\tdecoder\tregistered-symbol\tfoundation\tvendored-crates\taction-wire\tnode115-deps-wave-content-572ce20', '0x58d9a00\t0x58d9b10\t272\tvisit_bytes\tregistered-claim\tbridge\t-\taction-wire\tnode115-fp-serde2-bridge-58d9a00', '0x5942670\t0x5942689\t25\texpecting\ttype-unsettled\tbridge\t-\taction-wire\tnode115-fp-w3-exp-166-struct-voteethdepositaction-5942670']

def decisions_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DECISIONS_EXACT else 'decisions.tsv'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if decisions_exact_mismatch(open(_exact_dir / 'decisions.tsv').read().splitlines()):
    raise AssertionError('decisions.tsv exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert hashlib.sha256(elf).hexdigest() == SHA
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
assert len(roots) == 13 and callers(vote) == roots | outer
assert rows[vote]["result"] == "payload-part" and rows[wrapper]["result"] == "payload"
writer = 0x36b1600
arms = {45: (vote, keys, 0x46cc8b0), 83: (wrapper, ["action"], 0x421cde0)}
focus = groups.keys() | fields | expected
starts = focus | roots | outer | {writer, 0x46cc8b0, 0x421cde0}
with gzip.open(prior / "owners.tsv.gz", "rt") as f:
    old = {int(r[0], 16): r for r in csv.reader(f, delimiter="\t")
           if r[0].startswith("0x") and int(r[0], 16) in starts}

# Resolve only the requested FDEs. Header entries are data-relative, FDE PCs PC-relative.
h = 0xb9ea40
assert elf[h:h+4] == bytes.fromhex("011b033b")
i32 = lambda p: struct.unpack_from("<i", elf, p)[0]
index = range(i32(h+8))
def frame(s):
    k = bisect.bisect_left(index, s, key=lambda n: h + i32(h+12+8*n))
    assert h + i32(h+12+8*k) == s
    p = h + i32(h+16+8*k)
    cie = p + 4 - i32(p+4)
    assert 0xca6ed8 <= cie < p < 0x1418254 and i32(cie+4) == 0
    assert parse_cie(elf, cie, cie+8, cie+4+i32(cie), 0, 0)["fde_encoding"] == 0x1b
    assert p + 8 + i32(p+8) == s and i32(p+12) > 0
    end = s + i32(p+12)
    assert 0x1419300 <= s < end <= 0x63f0a00 and end == int(old[s][1], 16)
    return p, end

def registry():
    with open("research/byte-windows.json") as f:
        root = json.load(f)
    assert root["targets"]["node115"]["sha256"] == SHA
    yield from root["windows"]
    for path in root["shards"]:
        with open(path) as f:
            yield from json.load(f)["windows"]

win, code = {}, {}
for w in registry():
    if w["target"] == "node115" and w["start"] in starts:
        assert w["start"] not in win
        win[w["start"]] = w
assert focus <= win.keys()
for s in sorted(starts):
    p, end = frame(s)
    raw = elf[s-4096:end-4096]
    digest = hashlib.sha256(raw).hexdigest()
    ins = code[s] = list(md.disasm_lite(raw, s))
    assert ins and ins[-1][0]+ins[-1][1] == end
    w = win.get(s, {})
    if w:
        assert w["end"] == end and w["target_body_sha256"] == digest
    print("FDE", hex(s), hex(end), hex(p), elf[p:p+16].hex(), digest,
          w.get("id", "-"), w.get("component", "-"), w.get("dependency", "-"))

def raw_ins(i):
    a, size = i[:2]
    return elf[a-4096:a-4096+size]

def trace(label, block):
    print(label, hex(block[0][0]), b"".join(map(raw_ins, block)).hex())

def ref(i):
    assert i[2] == "lea" and "rip" in i[3]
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
    assert 0x430400 <= a < a+length <= 0xb9ea40
    data = elf[a:a+length]
    print("slice", hex(p), hex(off), elf[off:off+24].hex(), length, data.hex())
    return data.decode("ascii")

def slot(s, table, delta):
    va = table + delta
    assert va in offsets[s], "not instruction boundary"
    return code[s][offsets[s][va]:][:32]

offsets = {s: {i[0]: n for n, i in enumerate(code[s])} for s in roots | {writer}}
def entry(s, t, tag):
    p = t + 4*tag
    b = slot(s, t, i32(p))
    print("slot", hex(s), hex(t), tag, hex(p), elf[p:p+4].hex(), hex(b[0][0]))
    return b

def check_arm(b, tag):
    name, names, _ = arms[tag]
    assert b[0][3].startswith("rdx,") and b[1][3].startswith("r8,")
    assert b[4][2:] == ("mov", f"ecx, {len(name):#x}") and b[5][2:] == ("mov", f"r9d, {len(names)}"), "arm lengths"
    assert elf[ref(b[0]):ref(b[0])+len(name)] == name.encode(), "type literal"
    assert b[6][2] == "call" and raw_ins(b[6])[0] == 0xe8
    return int(b[6][3], 16), ref(b[1])

tables, field_tables = {}, {}
for s in sorted(roots):
    ii = code[s]
    j = only(n for n, i in enumerate(ii) if i[2:] == ("jmp", "rax"))
    assert [i[2:] for i in ii[j-2:j]] == [("movsxd", "rax, dword ptr [rcx + rax*4]"), ("add", "rax, rcx")]
    assert ii[j-3][3].startswith("rcx,")
    trace("switch", ii[j-3:j+1])
    t = tables[s] = ref(ii[j-3])
    pair = []
    for tag, (name, names, _) in arms.items():
        b = entry(s, t, tag)
        dest, tab = check_arm(b, tag)
        assert only(calls(s, dest)) == b[6]
        if dest not in field_tables:
            assert [string(tab+16*k) for k in range(len(names))] == names
            field_tables[dest] = tab
        assert field_tables[dest] == tab
        stop = next(k for k, i in enumerate(b[7:], 7) if i[2] == "jmp" or i[2:] == ("mov", "qword ptr [rbx], rax"))
        assert [i[2] for i in b[7:stop] if i[2].startswith("j")] == ["je"]
        assert any(i[2] == "cmp" and i[3].endswith("], 6") for i in b[7:stop])
        assert b[stop-1][2] == "mov" and b[stop-1][3].endswith(f", {tag+134:#x}")
        trace("arm", b[:stop+1])
        print(name, hex(ref(b[0])), hex(tab), hex(b[6][0]), hex(dest), hex(b[stop-1][0]), b[stop-1][3])
        if s == 0x2bd6140:
            assert b[stop][2:] == ("jmp", "0x2bd8373") and b[stop-1][3].startswith("eax,")
        pair.append(dest)
    assert groups[pair[0]][0] == pair[1]
assert field_tables.keys() == groups.keys() | outer
store = code[0x2bd6140][offsets[0x2bd6140][0x2bd8373]]
assert store[2:] == ("mov", "qword ptr [rbx], rax")
trace("store", [store])

# Independent reverse direction. Serialize Action discriminant minus 134.
ii = code[writer]
assert b"".join(map(raw_ins, ii[2:6])).hex() == "488b06482d86000000b914000000480f43c8"
assert b"".join(map(raw_ins, ii[8:11])).hex() == "48630c884801c1ffe1"
trace("serialize", ii[:11])
for tag, strings in [(45, ["Action", "VoteEthDeposit", "type", vote]),
                     (83, ["Action", "L1ValidatorVoteBridgeDeposit", "type", "l1ValidatorVoteBridgeDeposit"])]:
    b = entry(writer, ref(ii[7]), tag)
    assert b[0][2:] == ("add", "rsi, 8") and b[16] == only(calls(writer, arms[tag][2]))
    trace("serialize-arm", b[:17])
    for k, name in enumerate(strings):
        a = ref(b[1+3*k])
        assert elf[a:a+len(name)] == name.encode()
        assert b[3+3*k][2] == "mov" and int(b[3+3*k][3].split(", ")[1], 0) == len(name)
        print("literal", hex(a), name)

def vtable(p, fn):
    assert elf[p-8192:p-8192+24] == struct.pack("<QQQ", 0, 0, 1)
    assert rel[p+24][0] == fn, "visitor relocation"

def byte_keys(ii):
    values = [int(op.split(", ")[1], 0) for _, _, mn, op in ii
              if mn == "cmp" and op.startswith("byte ptr [rsi")]
    assert bytes(values) == b"userusdethId", "key bytes"
    results = [int(op.split(", ")[1], 0) for _, _, mn, op in ii
               if mn == "mov" and op.startswith("word ptr [rax], ")]
    assert results in ([0, 256, 512], [9, 265, 521])
    assert [op for _, _, mn, op in ii if mn == "cmp" and op.startswith("rdx,")] == ["rdx, 3", "rdx, 4", "rdx, 5"]

def edges(s, dest):
    hits = calls(s, dest)
    assert len(hits) == 2
    for i in hits:
        print("edge", hex(s), hex(i[0]), raw_ins(i).hex(), hex(dest))

for d, (parent, visitor, expect) in groups.items():
    edges(parent, d)
    edges(d, visitor)
    tab = field_tables[d]
    assert len(refs(d, tab)) == 2
    for x in refs(d, tab):
        trace("decoder-fields", [x])
    i = only(refs(visitor, tab))
    print("visitor-fields", hex(visitor), hex(i[0]), hex(tab))
    byte_keys(code[visitor])
    trace("visit_bytes", code[visitor])
    # The derive diagnostic and the Expected trait object are separate anchors.
    derive = only((ref(i) for i in code[d] if i[2] == "lea" and "rip" in i[3] and
                   ref(i) in rel and elf[rel[ref(i)][0]:rel[ref(i)][0]+27] == b"struct VoteEthDepositAction"))
    assert string(derive) == "struct VoteEthDepositAction with 3 elements"
    trace("derive", [only(refs(d, derive))])
    p = only(a for a, (fn, _) in rel.items() if fn == expect) - 24
    vtable(p, expect)
    off = rel[p+24][1]
    i = only(refs(d, p))
    k = code[d].index(i)
    print("vtable", hex(d), hex(p), elf[p-8192:p-8192+24].hex(), hex(off), elf[off:off+24].hex(), hex(expect))
    trace("pass-vtable", code[d][k:k+4])
    v = code[expect]
    assert len(v) == 6 and v[4][2:] == ("mov", "edx, 0x1b") and v[5][2:] == ("jmp", "rax")
    assert elf[ref(v[3]):ref(v[3])+27] == b"struct VoteEthDepositAction"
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
assert found == wanted and len(found) == 33, (found-wanted, wanted-found)
print("rel32 reconciled", len(found))
print("PASS", len(starts), "FDEs", len(win), "registry hashes", 2*len(roots), "decoder arms", len(arms), "serializer arms")

def reject(name, check, reason):
    try:
        check()
    except AssertionError as err:
        assert str(err) == reason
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
    assert (w["component"], w.get("dependency")) == (("foundation", "vendored-crates") if s in groups else ("bridge", None))
    print("owner", hex(s), hex(w["end"]), w["end"]-s, role, old[s][6], w["component"],
          w.get("dependency", "-"), "action-wire", w["id"], sep="\t")
for label, addrs in [("visitors", fields|expected), ("decoders", groups), ("all", focus)]:
    print("PASS", label, len(addrs), "bytes", sum(win[s]["end"]-s for s in addrs))
