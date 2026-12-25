"""Linux #115 inputs. Run from the repository root, with Python's -B."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path.cwd() / 'tools'))
import capstone as cs
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
PREFIX = 'research/work-items/RE-009-i3910-rayleaf42/'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CONFIG = json.loads((HERE / 'inputs.json').read_bytes())
ALL = sorted(int(k, 16) for k in CONFIG)
SHORT = [a for a in ALL if CONFIG[hex(a)]['length'] == 5]
CREATE = [a for a in ALL if 'nested-create' in CONFIG[hex(a)]['roles']]
VISIT = [a for a in ALL if a not in SHORT + CREATE]

def require(ok, why):
    if not ok:
        raise ValueError(why)


def one(sequence, why):
    values = list(sequence)
    require(len(values) == 1, (why, len(values)))
    return values[0]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canonical(d):
    return (json.dumps(d, indent=2) + '\n').encode()


def digest_target():
    data = Path(u.TARGET).read_bytes()
    require(sha(data) == u.SHA256 == DIGEST, 'wrong node')
    return data


def reference(r):
    if isinstance(r, list) or 'path' not in r:
        return r
    obj = json.loads(Path(r['path']).read_bytes())
    for k in r['pointer']:
        obj = obj[k]
    return obj


def section(p, n):
    require(p['encoding'] in ('binary', 'hex') and p.get('length', n) == n, 'source section')
    blob = Path(p['path']).read_bytes()
    if p['encoding'] == 'hex':
        blob = bytes.fromhex(blob.decode('ascii'))
    b = blob[p['offset']:p['offset'] + n]
    require(len(b) == n and sha(b) == p['body_sha256'], 'source body digest')
    return b


OBJ = json.loads((HERE/'objects.json').read_bytes())
MODELS = {
    0x141b3b0: 'Nonzero', 0x141b600: 'Label', 0x141b640: 'Flag', 0x141b7b0: 'Digest8',
    0x141b9a0: 'Key', 0x1603eb0: 'Real', 0x1603ec0: 'Real', 0x3d5e950: 'Stamp',
    0x41ad060: 'Nothing', 0x41f8050: 'Key', 0x43025f0: 'Key', 0x4305840: 'Record',
    0x44e99e0: 'Wide', 0x44e99f0: 'Wide', 0x457d470: 'Index', 0x457d480: 'Index',
    0x26e5580: 'small/root_0', 0x4307630: 'lists/root_6',
    0x430a330: 'maps/reserve', 0x43cfeb0: 'lists/root_1',
}


def method(a):
    model = MODELS[a]
    if a in SHORT:
        return OBJ['containers'][model]['pair' if model.startswith('maps') else 'forced']['method']
    return OBJ['traits'][model]['create' if a in CREATE else 'visit']


def base_inputs():
    data = {}
    require(set(ALL) == set(MODELS), 'model scope')
    for a in ALL:
        item, m = CONFIG[hex(a)], method(a)
        code = bytes.fromhex(m['code'])
        reloc = one(m['relocations'], 'method relocation')
        require(code == section(item['source'], item['length']), 'new compiler differs from old section')
        require(m['frame']['range'] == len(code), 'method range')
        data[a] = (code, [(reloc[0], reloc[1], reloc[3])])
    require(len(data) == 20 and sum(len(x[0]) for x in data.values()) == 116, 'scope')
    return data


def field_map(body, a):
    """RIP-relative memory and external direct branch operands."""
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    out = {}
    end = a + len(body)
    last = a
    for ins in dis.disasm(body, a):
        last = ins.address + ins.size
        for op in ins.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                off, width, dest = ins.disp_offset, ins.disp_size, last + op.mem.disp
            elif op.type == cs.CS_OP_IMM and (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)):
                if a <= op.imm < end:
                    continue
                off, width, dest = ins.imm_offset, ins.imm_size, op.imm
            else:
                continue
            k = ins.address - a + off
            require(width == 4 and k not in out, ('operand', hex(a), k))
            out[k] = (dest, ins.address, ins.mnemonic)
    require(last == end, ('incomplete disassembly', hex(a), hex(last), hex(end)))
    return out


def dests(code, a, offsets):
    return {k: a + k + 4 + struct.unpack_from('<i', code, k)[0] for k in offsets}


def zeroed(b, offsets):
    tmp = bytearray(b)
    for k in offsets:
        tmp[k:k+4] = bytes(4)
    return bytes(tmp)


def place(a, code, fields, destinations):
    require(list(destinations) == [k for k, _, _ in fields], 'placement coverage and order')
    out = bytearray(code)
    for k, typ, add in fields:
        v = destinations[k]
        require(typ in (2, 4, 9) and add == -4 and out[k:k+4] == bytes(4), 'field policy')
        struct.pack_into('<i', out, k, v + add - (a + k))
    return bytes(out)


def object_frame(f):
    return {k: f[k].hex() if isinstance(f[k], bytes) else f[k] for k in u.FIELDS}


def unpack_frame(f):
    return {k: bytes.fromhex(v) if k in ('cie', 'cfa', 'lsda') and v is not None
            else tuple(v) if k == 'types' and v is not None else v for k, v in f.items()}
