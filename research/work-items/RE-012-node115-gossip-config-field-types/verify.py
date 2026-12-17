#!/usr/bin/env python3
"""RE-012 node #115: the container types behind GossipConfigInner's Debug fields.

Re-derives from the pinned ELF which Debug implementation the GossipConfigInner formatter 0x5656a20
binds to each field, and what those implementations show about the field types: reserved_peer_ips
(+0x28) is printed as a set ('{'..'}') over a B-tree iterator built from (root, height, length), each
element as the four octets of a 4-byte value, and dropped by a B-tree teardown whose nodes are 0x38 (leaf) /
0x98 (internal) bytes with a u16 length at +0x36, i.e. BTreeSet of a 4-byte key; root_node_ips (+0x10) is
printed as a list ('['..']') over (ptr +8, len +0x10) with a 4-byte stride, each entry as the tuple 'Ip(..)';
n_gossip_peers (+0x0) is a 16-byte Option ('Some' for tag 1, otherwise 'None').

Uses the ELF reader and helpers of RE-012-node115-startup-join-input-sources (pinned by digest).
Static only: the target is read as bytes and decoded with Capstone; it is never executed or emulated.

    python3 research/work-items/RE-012-node115-gossip-config-field-types/verify.py [--write]
"""
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE / 'records.json'
ENGINE = ROOT / 'research/work-items/RE-012-node115-startup-join-input-sources/verify.py'
ENGINE_SHA256 = '12fb39c4d0aeec7f4e9de28d6f9cb6e1f3f48ebf9867a8ca949675e118cadf07'


def load_engine():
    raw = ENGINE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ENGINE_SHA256:
        print(f'FAIL: engine {ENGINE.relative_to(ROOT)} does not match its pinned digest')
        sys.exit(1)
    spec = importlib.util.spec_from_file_location('join_input_engine', ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load_engine()
need, h, x86 = v.need, v.h, v.x86

FMT, FMT_END = 0x5656a20, 0x5656bee         # GossipConfigInner Debug formatter
FIELD_SLOT = 0x64dfad0                      # DebugStruct field call slot used for every field
DYN_VT = 0x6407988                          # vtable of the &dyn Debug wrapper passed in r8
EXPECT = {  # field: (offset, indirections, vtable)
    'root_node_ips': (0x10, 1, 0x64ab550), 'try_new_peers': (0x40, 1, 0x64ab1f0), 'chain': (0x42, 1, 0x64ab570),
    'reserved_peer_ips': (0x28, 1, 0x64ab590), 'n_gossip_peers': (0x0, 1, 0x64ab5b0),
    'split_client_blocks': (0x41, 2, 0x64ab1d0)}
ORDER = ['root_node_ips', 'try_new_peers', 'chain', 'reserved_peer_ips', 'n_gossip_peers', 'split_client_blocks']


def formatter_fields(elf, ext):
    """Straight-line tracker over 0x5656a2e..0x5656b8f: each DebugStruct field call's name, data and vtable."""
    need(ext.get(FMT) == FMT_END, 'formatter FDE extent')
    ins = v.decode(elf, FMT, FMT_END)
    regs, mem, calls = {'rdi': ('S', 0)}, {}, []
    a = 0x5656a2e
    while a < 0x5656b8f:
        i = ins[a]
        m, ops = i.mnemonic, i.operands
        if m == 'lea':
            src = ops[1].mem
            if src.base == x86.X86_REG_RIP:
                val = ('G', v.rip_target(i, ops[1]))
            elif v.canon(i, src.base) == 'rsp':
                val = ('SP', src.disp)
            else:
                b = regs.get(v.canon(i, src.base))
                val = (b[0], b[1] + src.disp) if b and b[0] == 'S' else None
            regs[v.canon(i, ops[0].reg)] = val
        elif m == 'mov' and ops[0].type == x86.X86_OP_MEM:
            need(v.canon(i, ops[0].mem.base) == 'rsp', f'formatter store through another base at {h(a)}')
            mem[ops[0].mem.disp] = regs.get(v.canon(i, ops[1].reg)) if ops[1].type == x86.X86_OP_REG else None
        elif m == 'mov' and ops[1].type == x86.X86_OP_IMM:
            regs[v.canon(i, ops[0].reg)] = ('imm', ops[1].imm)
        elif m == 'mov' and ops[1].type == x86.X86_OP_REG:
            regs[v.canon(i, ops[0].reg)] = ('SP', 0) if v.canon(i, ops[1].reg) == 'rsp' else regs.get(v.canon(i, ops[1].reg))
        elif m == 'mov' and ops[1].type == x86.X86_OP_MEM and ops[1].mem.base == x86.X86_REG_RIP:
            regs[v.canon(i, ops[0].reg)] = ('slot', v.rip_target(i, ops[1]))
        elif m == 'call':
            name, size = regs.get('rsi'), regs.get('rdx')
            need(name and name[0] == 'G' and size and size[0] == 'imm', f'formatter call at {h(a)}')
            label = elf.read(name[1], size[1]).decode()
            if ops[0].type == x86.X86_OP_MEM:
                calls.append({'call': h(a), 'struct': label})
            else:
                need(regs.get(v.canon(i, ops[0].reg)) == ('slot', FIELD_SLOT) and regs.get('r8') == ('G', DYN_VT),
                     f'field call at {h(a)} is not DebugStruct::field with the &dyn Debug wrapper')
                pair = regs.get('rcx')
                need(pair and pair[0] == 'SP', f'field {label}: no stack pair')
                data, vt, hops = mem.get(pair[1]), mem.get(pair[1] + 8), 1
                while data and data[0] == 'SP':
                    data, hops = mem.get(data[1]), hops + 1
                need(data and data[0] == 'S' and vt and vt[0] == 'G', f'field {label}: data {data} vtable {vt}')
                calls.append({'call': h(a), 'field': label, 'offset': data[1], 'indirections': hops, 'vtable': vt[1]})
            for r in v.CALLER_SAVED:
                regs.pop(r, None)
        else:
            for r in i.regs_access()[1]:
                regs.pop(v.canon(i, r), None)
        a += i.size
    need(calls[0].get('struct') == 'GossipConfigInner', f'struct name {calls[:1]}')
    fields = calls[1:]
    got = {c['field']: (c['offset'], c['indirections'], c['vtable']) for c in fields}
    need([c['field'] for c in fields] == ORDER and got == EXPECT, f'field binding {got}')
    out = []
    for c in fields:
        vt = c['vtable']
        size, align = struct.unpack('<QQ', elf.read(vt + 8, 16))
        out.append({'field': c['field'], 'offset': h(c['offset']), 'value_indirections': c['indirections'],
                    'vtable': h(vt), 'drop': h(elf.relative[vt]) if vt in elf.relative else None,
                    'size': h(size), 'align': align, 'fmt': h(elf.relocated(vt + 0x18))})
    return out


def text_at(elf, va, n, expect, what):
    raw = elf.read(va, n)
    need(raw == expect, f'text at {h(va)} ({what}): {raw!r}')
    return {'va': h(va), 'text': expect.decode(), 'meaning': what}


def reserved_fmt(elf, ext):
    need(ext.get(0x5431a50) == 0x5431b05, 'reserved fmt FDE extent')
    return [
        v.exact(elf, 0x5431a64, '488d3570d003fb' 'ba01000000' 'ff5018', 'write_str(0x46eadb, 1): the set opening'),
        text_at(elf, 0x46eadb, 1, b'{', 'DebugSet opening'),
        v.exact(elf, 0x5431a80, '488b03' '488b4b08' '31d2' '4889c6' '4885c0' '0f95c2' '7404' '488b7310',
                'root = +0, height = +8; root non-null selects length = +0x10'),
        v.exact(elf, 0x5431a98, '4889542410' '48c744241800000000' '4889442420' '48894c2428' '4889542430'
                '48c744243800000000' '4889442440' '48894c2448' '4889742450',
                'iterator: front (some, 0, root, height), back (some, 0, root, height), length'),
        v.exact(elf, 0x5431ad5, 'e8d6c7cbff', 'call 0x50ee2b0 (entries over the iterator)'),
        v.exact(elf, 0x5431aee, '488d3557cd03fb' 'ba01000000' 'ff5018', 'write_str(0x46e84c, 1): the set closing'),
        text_at(elf, 0x46e84c, 1, b'}', 'DebugSet closing'),
    ]


def root_fmt(elf, ext):
    need(ext.get(0x5b3e470) == 0x5b3e53d, 'root fmt FDE extent')
    return [
        v.exact(elf, 0x5b3e481, '4c8b6708' '4c8b6f10', 'ptr = +8, len = +0x10'),
        v.exact(elf, 0x5b3e494, '488d35410693fa' 'ba01000000', 'write_str(0x46eadc, 1): the list opening'),
        text_at(elf, 0x46eadc, 1, b'[', 'DebugList opening'),
        v.exact(elf, 0x5b3e4b8, '49c1e502', 'len * 4'),
        v.exact(elf, 0x5b3e4e0, '4c89642410' '4983c404', 'entry pointer, then advance by 4'),
        v.exact(elf, 0x5b3e51c, '488d352b0393fa' 'ba01000000', 'write_str(0x46e84e, 1): the list closing'),
        text_at(elf, 0x46e84e, 1, b']', 'DebugList closing'),
    ]


def reserved_drop(elf, ext):
    need(ext.get(0x5643c60) == 0x5643c65 and ext.get(0x5249e80) == 0x524a15a, 'drop FDE extents')
    return [
        v.exact(elf, 0x5643c60, 'e91b62c0ff', 'drop glue tail-calls 0x5249e80'),
        v.exact(elf, 0x5249e8b, '488b1f' '4885db' '0f84b4010000' '4c8b6f08' '4c8b7710',
                'root = +0 (null: nothing to free), height = +8, length = +0x10'),
        v.exact(elf, 0x5249eaa, '41bf38000000', 'leaf node size 0x38'),
        v.exact(elf, 0x5249ed9, '0fb74f36', 'node length: u16 at +0x36'),
        v.exact(elf, 0x5249f20, '488b7f38', 'descend through the first edge at +0x38'),
        v.exact(elf, 0x5249fa0, '440fb76f34', 'parent index: u16 at +0x34'),
        v.exact(elf, 0x5249fa8, 'be98000000' '490f44f7' '31d2' '41ffd4',
                'free 0x98 (internal) or 0x38 (leaf, height 0) through slot 0x64df4a0'),
        v.exact(elf, 0x5249eb0, '4c8b25e9552901', 'r12 = [0x64df4a0], the deallocation slot'),
    ]


def set_element(elf, ext):
    """The set's entry loop 0x50ee2b0 formats each element through slot 0x64e1068: four octets of a 4-byte value."""
    need(ext.get(0x50ee2b0) == 0x50ee4fa and ext.get(0x16885f0) == 0x168871d, 'set element FDE extents')
    need(elf.relocated(0x64e1068) == 0x16885f0, 'set element slot')
    return [
        v.exact(elf, 0x50ee2f3, '488d7c2440' 'e8b3aa0400', 'next element from the B-tree iterator (call 0x5138db0)'),
        v.exact(elf, 0x50ee34f, '4889c7' '4c89f6' 'ff150d2d3f01', 'element Debug: call [0x64e1068](element, formatter)'),
        {'slot': h(0x64e1068), 'target': h(0x16885f0), 'meaning': 'RELATIVE relocation of the element slot'},
        v.exact(elf, 0x16885fc, '8b07' '8945f4' 'f6461318' '0f8481000000',
                'load the 4-byte value; no width/precision flag (bits 27, 28) -> the plain path'),
        v.exact(elf, 0x1688613, '488d45f5' '488d4df6' '488d55f7' '488d75f4', 'pointers to its four bytes, one per octet'),
    ]


def root_element(elf, ext):
    """The list's element vtable 0x64a1650 formats each 4-byte entry as the one-field tuple Ip(..)."""
    need(ext.get(0x5a2d200) == 0x5a2d328 and elf.relocated(0x64a1650 + 0x18) == 0x5a2d200, 'root element fmt')
    return [
        v.exact(elf, 0x5b3e4bc, '488d1d8d319600', 'element vtable 0x64a1650 for each list entry'),
        v.exact(elf, 0x5a2d210, '488b07', 'element reference'),
        v.exact(elf, 0x5a2d223, '488d35d6cff0fa' 'ba02000000', 'write_str(0x93a200, 2)'),
        text_at(elf, 0x93a200, 2, b'Ip', 'tuple name'),
        v.exact(elf, 0x5a2d252, '488d356b15a4fa' 'ba01000000', 'write_str(0x46e7c4, 1)'),
        text_at(elf, 0x46e7c4, 1, b'(', 'field opening'),
        v.exact(elf, 0x5a2d268, '488d7c2408' '4c89fe' 'e80bba6aff', 'field Debug through 0x50d8c80 on the same reference'),
        v.exact(elf, 0x5a2d30f, '488d353715a4fa' 'ba01000000', 'write_str(0x46e84d, 1)'),
        text_at(elf, 0x46e84d, 1, b')', 'field closing'),
    ]


def option_fmt(elf, ext):
    need(ext.get(0x564d200) == 0x564d358, 'n_gossip_peers fmt FDE extent')
    return [
        v.exact(elf, 0x564d210, '833f01' '753c' '4883c708', 'tag dword 1 -> the value at +8'),
        v.exact(elf, 0x564d229, '488d3580cde0fa' 'ba04000000', 'write 4 bytes at 0x459fb0'),
        text_at(elf, 0x459fb0, 4, b'Some', 'the tag-1 arm'),
        v.exact(elf, 0x564d25c, '488d355dcee0fa' 'ba04000000', 'write 4 bytes at 0x45a0c0'),
        text_at(elf, 0x45a0c0, 4, b'None', 'the other arm'),
    ]


def derive(data, ext, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == v.DIGEST, 'target digest')
    elf = v.Elf(data)
    fields = formatter_fields(elf, ext)
    by = {f['field']: f for f in fields}
    need(by['reserved_peer_ips']['fmt'] == '0x5431a50' and by['reserved_peer_ips']['drop'] == '0x5643c60'
         and by['reserved_peer_ips']['size'] == '0x18', 'reserved vtable')
    need(by['root_node_ips']['fmt'] == '0x5b3e470' and by['root_node_ips']['size'] == '0x18', 'root vtable')
    need(by['n_gossip_peers']['fmt'] == '0x564d200' and by['n_gossip_peers']['size'] == '0x10'
         and by['n_gossip_peers']['drop'] is None, 'n_gossip_peers vtable')
    return {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': v.DIGEST, 'size': len(data)},
            'engine': {'path': str(ENGINE.relative_to(ROOT)), 'sha256': ENGINE_SHA256},
            'formatter': {'fde': [h(FMT), h(FMT_END)], 'field_slot': h(FIELD_SLOT), 'dyn_wrapper_vtable': h(DYN_VT),
                          'fields_in_call_order': fields},
            'reserved_peer_ips_fmt': reserved_fmt(elf, ext),
            'reserved_peer_ips_drop': reserved_drop(elf, ext),
            'reserved_peer_ips_element': set_element(elf, ext),
            'root_node_ips_fmt': root_fmt(elf, ext),
            'root_node_ips_element': root_element(elf, ext),
            'n_gossip_peers_fmt': option_fmt(elf, ext),
            'conclusion': {'reserved_peer_ips': 'B-tree set of a 4-byte key printed as four octets '
                                                '(BTreeSet<Ipv4Addr>; Debug {..}; nodes 0x38 leaf / 0x98 internal)',
                           'root_node_ips': 'Vec of 4-byte entries printed as the tuple Ip(..) (Debug [..])',
                           'n_gossip_peers': 'Option of an 8-byte payload (16 bytes; tag 1 = Some, otherwise None)',
                           'debug_open_close': {'reserved_peer_ips': '{}', 'root_node_ips': '[]'},
                           'root_element_debug_name': elf.read(0x93a200, 2).decode()}}


CONTROLS = [  # (VA, replacement bytes, substring of the expected rejection, what the mutation does)
    (0x46eadb, '5b', 'text at 0x46eadb', 'set opening byte becomes ['),
    (0x93a201, '50', 'text at 0x93a200', 'root entry tuple name becomes IP'),
    (0x50ee357, '15', 'bytes at 0x50ee34f', 'set elements formatted through another slot'),
    (0x5656a94, 'b8', 'field binding', 'reserved field passed with the root vtable 0x64ab550'),
    (0x5656a40, '20', 'field binding', 'reserved field data at +0x20'),
    (0x5249eac, '40', 'bytes at 0x5249eaa', 'leaf node size 0x40'),
    (0x5249edc, '34', 'bytes at 0x5249ed9', 'node length read at +0x34'),
    (0x5b3e4bb, '03', 'bytes at 0x5b3e4b8', 'root list stride 8'),
    (0x564d212, '00', 'bytes at 0x564d210', 'Option tag compared with 0'),
]


def main():
    write = '--write' in sys.argv[1:]
    data = v.TARGET.read_bytes()
    _, fdes, _ = v.fde_extents(data)
    ext = {f['start']: f['end'] for f in fdes}
    records = derive(data, ext)
    elf = v.Elf(data)
    outcomes = []
    for va, patch, reason, what in CONTROLS:
        try:
            derive(v.mutated(data, elf, va, patch), ext, authenticate=False)
        except v.Fail as exc:
            need(reason in str(exc), f'control {va:#x} rejected for another reason: {exc}')
            outcomes.append({'va': h(va), 'patch': patch, 'mutation': what, 'rejected': str(exc)})
            continue
        raise v.Fail(f'control {va:#x} ({what}) was accepted')
    records['corruption_controls'] = outcomes
    out = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        RECORDS.write_text(out)
    else:
        need(RECORDS.exists() and RECORDS.read_text() == out, 'records.json differs from the derived records')
    print(f'OK: authenticated {v.DIGEST[:16]}...; reserved_peer_ips (+0x28) = B-tree set of four-octet keys '
          f'(Debug {{}}, nodes 0x38/0x98); root_node_ips (+0x10) = list of Ip(..) entries (Debug []); '
          f'n_gossip_peers (+0x0) = Option (Some/None); {len(outcomes)}/{len(CONTROLS)} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except v.Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
