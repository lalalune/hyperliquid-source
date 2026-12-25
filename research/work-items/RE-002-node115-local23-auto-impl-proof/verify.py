"""Static #115 envelope dispatch proof. Run from repository root."""
import hashlib
import json
from pathlib import Path
import re
import struct

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP, X86_REG_RBX
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
prior = Path("research/work-items/RE-011-i3922-alloy-envelope-length")
vendor = Path("src/node115-db/vendor")
tx = vendor / "alloy-consensus-2.1.1/src/transaction"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(file):
    raw = file.read_bytes()
    print(file.relative_to(vendor), sha(raw))
    return raw.decode()


macro = vendor / "auto_impl-1.4.0"
assert "proc-macro = true" in source(macro / "Cargo.toml")
gen = source(macro / "src/gen.rs")
assert "#proxy_ty_param::#fn_name #generic_types(self, #args)" in gen
eip = source(vendor / "alloy-eips-2.1.1/src/eip2718.rs")
assert "#[auto_impl(&)]\npub trait Encodable2718" in eip
assert "fn network_len(&self)" in eip and eip.splitlines()[296][12:].startswith("payload_length +=")
rlp = source(tx / "rlp.rs")
assert "#[auto_impl::auto_impl(&, Arc)]\npub trait RlpEcdsaEncodableTx" in rlp
enum = source(tx / "envelope.rs").split("pub enum EthereumTxEnvelope<Eip4844> {")[1].split("}")[0]
variants = re.findall(r'#\[envelope\(ty = (\d)\)\]\s+(\w+)\(Signed<', enum)
assert [k for k, _ in variants] == list("01234")

stream = open("artifacts/node/115/hl-node", "rb")
data = stream.read()
assert sha(data) == target
print("node115", target)
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"
loads = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments("PT_LOAD")]


def read(a, n):
    off, = [p + a - b for b, size, p in loads if b <= a and a + n <= b + size]
    return data[off:off+n]


rela = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
ends = {}


def frame(fde, entry):
    _, back, delta, size = struct.unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x103d604)
    assert read(cie + (16 if cie == 0xca6ed8 else 24), 1) == b"\x1b"
    assert fde + 8 + delta == entry
    ends[entry] = entry + size
    body = read(entry, size)
    ins = list(md.disasm(body, entry))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)
    print(f"fde={fde:x} entry={entry:x} size={size}")
    return body


def rip(i):
    assert i.operands[-1].mem.base == X86_REG_RIP
    return i.address + i.size + i.disp


def call(i, slots):
    assert i.mnemonic == "call"
    if i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return slots[rip(i)]


def location(site):
    i = code[site]
    assert i.mnemonic == "lea" and call(code[site+i.size], rela) == 0x1681da0
    ptr = rip(i)
    length, line, col = struct.unpack("<QII", read(ptr+8, 16))
    path = read(rela[ptr], length).decode().split("/z_vendor/")[1]
    return path, line, col


base = 0x1756750
body = frame(0xccc52c, base)
frame(0x107af34, 0x1720370)
record, = json.loads((prior / "records.json").read_text())["records"]
obj = (prior / "bodies.bin").read_bytes()
assert record["start"] == base and len(body) == len(obj) == 1085
assert sha(body) == record["target_body_sha256"]
assert sha(obj) == record["source_body_sha256"]
diff = {j for j, (x, y) in enumerate(zip(obj, body)) if x != y}
fields = set()
for rel in record["relocations"]:
    off = rel["offset"]
    assert rel["width"] == 4 and rel["type"] in (2, 4, 9) and rel["addend"] == -4
    i, = [i for i in code.values() if i.address+i.size == base+off+4]
    assert i.mnemonic in ("lea", "call")
    assert (i.imm_size if i.operands[-1].type == X86_OP_IMM else i.disp_size) == 4
    fields.update(range(off, off+4))
assert len(fields) == 72 and len(diff) == 71 and not diff-fields
print("object", sha(obj), "target body", sha(body), "raw differences", len(diff), "outside fields", len(diff-fields))

# Caller passes the element address and advances by the same size used for the byte count.
for a, operands in [(0x1720411, "rax, qword ptr [rsp + 0x8b8]"),
                    (0x172041e, "rbx, qword ptr [rsp + 0x8b0]"),
                    (0x1720426, "r12, rax, 0x150"), (0x1720440, "rdi, rbx"),
                    (0x1720448, "rbp, rax"), (0x1720451, "rbx, 0x150"),
                    (0x1756754, "rax, qword ptr [rdi]"), (0x1756757, "rdi, 0x10"),
                    (0x1756762, "rax, dword ptr [rcx + rax*4]")]:
    assert code[a].op_str == operands
assert call(code[0x1720443], rela) == base
assert code[0x172045f].operands[0].imm == 0x1720440
assert location(0x1756b59) == ("alloy-eips/src/eip2718.rs", 297, 13)
for a, n in [(0x1720440, 33), (base, 27)]:
    print(f"{a:x}", read(a, n).hex())
table = rip(code[0x175675b])
raw = read(table, 20)
print(f"table={table:x}", raw.hex())
for fde, start in [(0xca82cc, 0x1432a30), (0xca80c0, 0x14301f0), (0xca7ee8, 0x142dc20),
                   (0xcc98b4, 0x17171a0), (0xca7cf0, 0x142b800), (0xca7b08, 0x1428d10)]:
    frame(fde, start)

# Independent anchors in the callees, keyed by destination, never by table index.
anchors = {0x1432a30: 0x1432bad, 0x14301f0: 0x143047c, 0x142dc20: 0x142defc,
           0x142b800: 0x142bbc3, 0x1428d10: 0x142907f}


def trace(entries, slots):
    rows = []
    for (tag, name), delta in zip(variants, struct.unpack("<5i", entries)):
        arm = pc = table + delta
        while code[pc].mnemonic == "lea":
            pc += code[pc].size
        dest = call(code[pc], slots)
        leaf = dest
        if dest == 0x17171a0:
            assert location(0x17172e5) == ("alloy-consensus/src/transaction/rlp.rs", 62, 9)
            leaf = call(code[0x17171a4], slots)
        site = anchors[leaf]
        assert leaf <= site < ends[leaf]
        branches = [a for a, i in code.items() if leaf <= a < site and i.mnemonic == "jb"
                    and i.operands[0].imm == site]
        assert branches
        path, line, col = location(site)
        if path != f"alloy-consensus/src/transaction/{name.lower()}.rs":
            raise ValueError(f"tag {tag} expects {name}, reached {path}")
        rows.append((tag, name, arm, pc, dest, leaf, site, line, col, branches[0]))
    return rows


for tag, name, arm, pc, dest, leaf, site, line, col, branch in trace(raw, rela):
    rust = source(tx / (name.lower()+".rs"))
    assert "impl RlpEcdsaEncodableTx for Tx"+name in "\n".join(rust.splitlines()[:line])
    token = "self.rlp_encoded_fields_length()" if tag == "0" else "self.chain_id.length()"
    assert rust.splitlines()[line-1][col-1:].startswith(token)
    if arm != pc:
        assert code[arm].operands[1].mem.base == X86_REG_RBX
        assert code[arm].op_str.startswith("rsi, ")
        sig = code[arm].disp
    else:
        offsets = sorted(o.mem.disp for a, i in code.items() if pc < a < pc+0x100
                         for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RBX)
        sig = offsets[0]
        assert offsets == list(range(sig, sig+64, 8))
    assert sig == [0xa0, 0xb0, 0xc0, 0xe0, 0xd0][int(tag)]
    edge = "direct" if code[pc].operands[0].type == X86_OP_IMM else hex(rip(code[pc]))
    print(f"{tag} {name} arm={arm:x} call={pc:x} via={edge} dest={dest:x} leaf={leaf:x} "
          f"jb={branch:x} location_lea={site:x} line={line}:{col} sig=+{sig:x}")

swapped = raw[:4]+raw[8:12]+raw[4:8]+raw[12:]
slot = rip(code[0x17171a4])
print(f"nested call=17171a4 slot={slot:x} dest={rela[slot]:x}")
for label, entries, slots in [("swap 1/2", swapped, rela), ("redirect nested", raw, {**rela, slot: 0x1428d10})]:
    try:
        trace(entries, slots)
    except ValueError as error:
        print("rejected", label, str(error))
    else:
        raise AssertionError(label)
