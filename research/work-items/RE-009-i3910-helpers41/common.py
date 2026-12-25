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
PREFIX = 'research/work-items/RE-009-i3910-helpers41/'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DEBUG = (0x14cd240, 0x3f46e70)
PILOT = 'ab3e9153e6d17742a9344026f1a29218daa8a75d1b1631dda8c6bce77c540f71'
DRIFT, DESER, TAG, BOOL, VISIT, INPLACE = 0x152d390, 0x21dc080, 0x2305a10, 0x2632950, 0x2717070, 0x2778e10
DEALLOC, SHUT, LIST, INSERT = 0x2b2cf40, 0x2b2ea10, 0x2e4bb60, 0x3901200
UINT, ONCE, ARC, NUM = 0x43c59d0, 0x43ccd70, 0x457c3f0, 0x4c225d0
ALL = sorted(DEBUG + (DRIFT, DESER, TAG, BOOL, VISIT, INPLACE, DEALLOC, SHUT, LIST, INSERT,
                      UINT, ONCE, ARC, NUM))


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


def signature(rel):
    return (rel['offset'], rel.get('kind', rel.get('type')), rel['addend'])


def base_inputs(archived=False):
    """Placement reads sections and fresh object projections only.

    The archived relocation ledgers can include observed addresses elsewhere
    in the same files. Consult their compiler entries during object capture
    and after the predicted displacements are fixed.
    """
    units = [] if archived else json.loads((HERE/'objects.json').read_bytes())['functions']
    data = json.loads((HERE / 'inputs.json').read_bytes())
    require(sorted(int(k, 16) for k in data) == ALL, 'scope')
    out = {}
    for key, record in data.items():
        a = int(key, 16)
        code = section(record['source'], record['length'])
        if archived:
            raw = reference(record['fields'])
            require(all(f.get('width', 4) == 4 for f in raw), 'field width')
            fields = [signature(f) for f in raw]
        else:
            fields = list(one({tuple(signature(f) for f in row['relocations']) for row in units
                               if key in row['matches'] and row['code_sha256'] == sha(code)},
                              ('independent object relocations', key)))
        end = 0
        for k, typ, add in fields:
            require(k >= end and typ in (2, 4, 9) and add == -4 and code[k:k+4] == bytes(4),
                    (key, k, 'unexpected input'))
            end = k + 4
        out[a] = (code, fields)
    require(sum(len(b) for b, _ in out.values()) == 3207 and
            sum(len(f) for _, f in out.values()) == 66, 'scope totals')
    return out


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
