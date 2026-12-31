#!/usr/bin/env python3
"""RE-005 / issue #3912: verify the node #115 Action MessagePack dispatcher packet.

Static reads of the pinned ELF only; nothing here executes the node.

  python3 verify.py                    check the committed packet against node #115
  python3 verify.py --build-dir DIR    also re-extract the four rebuilds made by build.sh DIR
  python3 verify.py --generate --build-dir DIR
                                       rewrite records.json and rebuilt.bin from DIR/{1,2,ctx-1,ctx-2}
  python3 verify.py --profile N DIR    print the cgu_sweep.tsv rows of one build (cgu_sweep.sh)
"""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from replaced_rows import unfilled  # noqa: E402

_SPEC = importlib.util.spec_from_file_location('re005_action_serialize_gen', PACKET / 'gen_source.py')
gen_source = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gen_source)

WORK_ITEM = PACKET.name
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = ('--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 '
         '-Csave-temps --target x86_64-unknown-linux-gnu --crate-type bin '
         '--crate-name re005_action_serialize')
DEPENDENCIES = ('serde/serde_core/serde_derive 1.0.229, rmp 0.8.14, rmp-serde 1.3.0, '
                'tikv-jemallocator 0.6.0 from the RE-005-node115-wave20-rmp-serde-a-census '
                'harness Cargo.lock (--offline --locked)')
# Second build for serialize_entry::<str, str>: action_serialize.rs + entry_context.rs, 5 codegen units.
ENTRY_CONTEXT = {
    'source': 'action_serialize.rs + entry_context.rs',
    'flags': FLAGS.replace('-Ccodegen-units=16', '-Ccodegen-units=5') + ' --extern rmp',
}
BUILDS = {'main': ('1', '2'), 'entry-context': ('ctx-1', 'ctx-2')}
DISPATCH, DISPATCH_END = 0x36B1600, 0x36B3F7D
TABLE, ARMS, NICHE_INDEX, TAG_BASE = 0x799F5C, 92, 20, 0x86
UNIT_STRUCT = 0x471C040
GOT_KINDS = {9, 41, 42}  # R_X86_64_GOTPCREL, GOTPCRELX, REX_GOTPCRELX
SIGNING = ROOT / 'research/work-items/RE-005-node115-action-signing/noop.tsv'
NONCE, EXPIRY, VAULT_ADDRESS = 42, 999, b'\x22' * 20  # synthetic inputs shared with RE-005-node115-action-signing
VECTOR_COLUMNS = ['chain', 'vault', 'expiry', 'source', 'preimage', 'connection_id', 'digest']

FIRST_PARTY_BASIS = ('Exact node #115 .text FDE (no LSDA) matched by independent rustc 1.95.0 ThinLTO rebuild '
                     '(two deterministic builds) with verified rodata literal, jump-table and callee bindings')
SPECS = [
    {
        'id': 'node115-fp-re005-action-serialize-36b1600',
        'label': 'action-wire Action MessagePack Serialize::serialize, 92-arm internally tagged dispatcher (0x36b1600)',
        'component': 'action-wire',
        'start': DISPATCH,
        'end': DISPATCH_END,
        'symbol': ('..action..Action$GT$9serialize17h',),
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': FIRST_PARTY_BASIS,
    },
    {
        'id': 'node115-fp-re005-validator-l1-stream-36ab7f0',
        'label': 'action-wire ValidatorL1StreamAction tagged MessagePack Serialize::serialize (0x36ab7f0)',
        'component': 'action-wire',
        'start': 0x36AB7F0,
        'end': 0x36AB90C,
        'symbol': ('..action..ValidatorL1StreamAction$GT$9serialize17h',),
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': FIRST_PARTY_BASIS,
        # Same extent and digest already in the registry from RE-005-i3912-tagged-arm-l1stream.
        'registered_as': 'node115-fp-i3912-tagged-arm-validator-l1-stream-36ab7f0',
    },
    {
        'id': 'node115-re005-serde-tagged-unit-struct-471c040',
        'label': ('serde (1.0.229) TaggedSerializer<&mut rmp_serde::Serializer>::serialize_unit_struct '
                  '(0x471c040)'),
        'component': 'foundation',
        'dependency': 'vendored-crates',
        'start': UNIT_STRUCT,
        'end': 0x471C15B,
        'symbol': ('TaggedSerializer$LT$S$GT$$u20$as$u20$serde_core..ser..Serializer$GT$21serialize_unit_struct',),
        'source_kind': 'published-crate rebuild',
        'boundary_basis': ('Exact node #115 .text FDE and its 20-byte LSDA matched by rustc 1.95.0 ThinLTO rebuild '
                           'of unmodified crates.io serde 1.0.229/rmp-serde 1.3.0 generic code monomorphized by the '
                           'RE-005 Action dispatcher source, with verified GOT, PLT and callee bindings'),
    },
    {
        'id': 'node115-re005-serde-serialize-entry-str-str-41b1ac0',
        'label': ('serde_core (1.0.229) SerializeMap::serialize_entry::<str, str> for rmp_serde (1.3.0) '
                  'MaybeUnknownLengthCompound (0x41b1ac0)'),
        'component': 'foundation',
        'dependency': 'vendored-crates',
        'start': 0x41B1AC0,
        'end': 0x41B1B9B,
        'symbol': ('SerializeMap15serialize_entry',),
        'build': 'entry-context',
        'source_kind': 'published-crate rebuild',
        'boundary_basis': ('Exact node #115 .text FDE (no LSDA) matched by rustc 1.95.0 ThinLTO rebuild of unmodified '
                           'crates.io serde 1.0.229/rmp-serde 1.3.0/rmp 0.8.14 generic code in the RE-005 '
                           'entry-context build (5 codegen units, two deterministic builds), with verified callee, '
                           'GOT and panic-location bindings; the 5-unit arrangement is not node #115 layout (README)'),
    },
]
# FDEs this source also compiles but does not reproduce; kept as negative results.
UNMATCHED = [
    {'start': 0x46D72C0, 'end': 0x46D7389, 'symbol': ('..payloads..ReassessFeesAction$GT$9serialize17h',),
     'same_shape': True,
     'note': ('ReassessFees zero-sized payload serializer; the empty-struct stand-in does not reproduce it, but '
              'its body (outside relocation fields) equals the index-64 payload serializers of two other '
              'node #115 Action serializer copies')},
    {'start': 0x41B1AC0, 'end': 0x41B1B9B, 'symbol': ('SerializeMap15serialize_entry',),
     'note': 'serde_core SerializeMap::serialize_entry for rmp_serde MaybeUnknownLengthCompound '
             '(called by 0x471c040); in the 16-CGU build it re-checks the compound state after the '
             'known-length key write; the entry-context build reproduces it (record 4)'},
]
# Functions profiled in every build (size, codegen unit, relocation-qualified or not): the packet's four
# FDEs, the other functions on the noop path (0x471c040 -> write_map_len, serialize_entry -> write_str x2,
# MaybeUnknownLengthCompound::end; write_str 0x41c6610 -> do_reserve_and_handle) and ReassessFees.
PROFILE = [
    ('Action::serialize', DISPATCH, ('..action..Action$GT$9serialize17h',)),
    ('ValidatorL1StreamAction::serialize', 0x36AB7F0, ('..action..ValidatorL1StreamAction$GT$9serialize17h',)),
    ('TaggedSerializer::serialize_unit_struct', UNIT_STRUCT, SPECS[2]['symbol']),
    ('SerializeMap::serialize_entry::<str, str>', 0x41B1AC0, ('SerializeMap15serialize_entry',)),
    ('rmp::encode::write_str (serializer)', 0x41C6110, ('3rmp6encode3str9write_str17h',)),
    ('rmp::encode::write_str (Vec<u8> buffer)', 0x41C6610, ('3rmp6encode3str9write_str17h',)),
    ('rmp::encode::write_map_len', 0x3D4F6D0, ('3rmp6encode13write_map_len17h',)),
    ('MaybeUnknownLengthCompound::end', 0x41ABA50, ('MaybeUnknownLengthCompound', 'SerializeMap$GT$3end17h')),
    ('RawVec::do_reserve_and_handle', 0x43BD910, ('21do_reserve_and_handle17h',)),
    ('ReassessFeesAction::serialize', 0x46D72C0, UNMATCHED[0]['symbol']),
]
ENTRY, ENTRY_CALLER, ENTRY_CALLEES = '0x41b1ac0', '0x471c040', ('0x41c6110', '0x41c6610')
# ReassessFees 0x46d72c0: unmatched here, matched and registered by RE-005-i3912-tagged-arm-reassess-fees.
REASSESS_WINDOW = 'node115-fp-i3912-tagged-arm-reassess-fees-46d72c0'
# Name-order evidence around 0x41b1ac0 in node #115 (README). 0x41c5410 is serde's default Visitor::visit_u8.
VISIT_U8, VISIT_U8_END, DE_ERROR_CUSTOM = 0x41C5410, 0x41C5489, 0x3046740
INVALID_TYPE_FMT, INVALID_TYPE_TEMPLATE = 0x44F07A, b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'
NAME_ORDER_115 = [  # (registry window id, or None for this packet's record; start; end; mangled path in its label)
    (None, 0x41B1AC0, 0x41B1B9B, '_ZN10serde_core3ser12SerializeMap15serialize_entry'),
    ('node115-w20-rmp-serde-a-41b5dd0', 0x41B5DD0, 0x41B5FA6, '_ZN10serde_core3ser12SerializeMap15serialize_entry'),
    ('node115-w20-rmp-serde-a-41c3b90', 0x41C3B90, 0x41C3DD3, '_ZN10serde_core3ser5impls'),
    ('node115-rmp-json-w13-41c5410', VISIT_U8, VISIT_U8_END, '_ZN10serde_core2de7Visitor8visit_u8'),
    ('node115-rmp-encode-41c5b90', 0x41C5B90, 0x41C5D2A, '_ZN3rmp6encode3bin13write_bin_len'),
    ('node115-rmp-encode-41c6110', 0x41C6110, 0x41C6606, '_ZN3rmp6encode3str9write_str'),
    ('node115-w20-rmp-serde-a-41c6610', 0x41C6610, 0x41C6824, '_ZN3rmp6encode3str9write_str'),
]
SWEEP_CGUS = list(range(1, 17)) + [32]
SWEEP_COLUMNS = ['codegen_units', 'start_va', 'function', 'target_bytes', 'compiled', 'matched']


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond, msg):
    if not cond:
        raise AssertionError(msg)


# ---------------------------------------------------------------- target

class Node:
    def __init__(self):
        self.data = (ROOT / TARGET_REL).read_bytes()
        require(sha(self.data) == TARGET_SHA256, 'node #115 SHA-256 mismatch')
        self.secs = [s for s in sections(self.data) if s['type'] != 8 and s['flags'] & 2]
        self.by_name = {s['name']: s for s in sections(self.data)}
        self.frames = {f['start']: f for f in fde_extents(self.data)[1] if f['section'] == '.text'}
        rela = self.by_name['.rela.dyn']
        self.got = {off: add for off, info, add in
                    struct.iter_unpack('<QQq', self.data[rela['offset']:rela['offset'] + rela['size']])
                    if info & 0xFFFFFFFF == 8}
        dynsym, dynstr, rplt = (self.by_name[n] for n in ('.dynsym', '.dynstr', '.rela.plt'))

        def dyn_name(index):
            name = dynstr['offset'] + struct.unpack_from('<I', self.data, dynsym['offset'] + 24 * index)[0]
            return self.data[name:self.data.index(b'\0', name)].decode()
        self.jump_slots = {off: dyn_name(info >> 32) for off, info, _ in
                           struct.iter_unpack('<QQq', self.data[rplt['offset']:rplt['offset'] + rplt['size']])
                           if info & 0xFFFFFFFF == 7}  # R_X86_64_JUMP_SLOT

    def read(self, va: int, n: int) -> bytes:
        for s in self.secs:
            if s['address'] <= va and va + n <= s['address'] + s['size']:
                return self.data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + n]
        raise ValueError(f'unmapped range {va:#x}+{n}')

    def i32(self, va: int) -> int:
        return struct.unpack('<i', self.read(va, 4))[0]

    def location(self, va: int) -> tuple[bytes, int, int] | None:
        """core::panic::Location at va: (file, line, col); the file pointer is an R_X86_64_RELATIVE."""
        ptr = self.got.get(va)  # every R_X86_64_RELATIVE addend, by offset
        if ptr is None:
            return None
        try:
            length, line, col = struct.unpack('<QII', self.read(va + 8, 16))
            return self.read(ptr, length), line, col
        except ValueError:
            return None

    def plt_symbol(self, va: int) -> str | None:
        """Dynamic symbol behind a .plt stub `jmp [rip+slot]`, via its R_X86_64_JUMP_SLOT."""
        plt = self.by_name['.plt']
        if not plt['address'] <= va < plt['address'] + plt['size'] or self.read(va, 2) != b'\xff\x25':
            return None
        return self.jump_slots.get(va + 6 + self.i32(va + 2))


def derive_arms(node: Node) -> list[dict]:
    """Re-derive the 92-arm table of 0x36b1600 from instructions and the jump table."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = list(md.disasm(node.read(DISPATCH, DISPATCH_END - DISPATCH), DISPATCH))
    require(ins[-1].address + ins[-1].size == DISPATCH_END, 'dispatcher does not decode to its FDE end')
    at = {i.address: k for k, i in enumerate(ins)}

    def rip(i):
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        return i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1) if m else None

    head = [(i.mnemonic, i.op_str) for i in ins[:11]]
    require(head[2] == ('mov', 'rax, qword ptr [rsi]') and head[3] == ('sub', f'rax, {TAG_BASE:#x}')
            and head[4] == ('mov', f'ecx, {NICHE_INDEX:#x}') and head[5] == ('cmovae', 'rcx, rax')
            and head[7][0] == 'lea' and rip(ins[7]) == TABLE
            and head[8] == ('movsxd', 'rcx, dword ptr [rax + rcx*4]') and head[10] == ('jmp', 'rcx'),
            'dispatcher selector prologue changed')
    rows = []
    for k in range(ARMS):
        arm = TABLE + node.i32(TABLE + 4 * k)
        require(arm in at, f'arm {k} does not start an instruction')
        j, slots, pending, add, loads, unit, call = at[arm], {}, None, 0, set(), {}, None
        while True:
            i = ins[j]
            m_imm = re.fullmatch(r'qword ptr \[rsp \+ (0x[0-9a-f]+|8)\], (0x[0-9a-f]+|\d+)', i.op_str)
            m_reg = re.fullmatch(r'qword ptr \[rsp \+ (0x[0-9a-f]+|8)\], rax', i.op_str)
            if i.mnemonic == 'lea' and i.op_str.startswith('rax, [rip'):
                pending = rip(i)
            elif i.mnemonic == 'lea' and i.op_str.startswith('rdx, [rip'):
                unit['ptr'] = rip(i)
            elif i.mnemonic == 'mov' and i.op_str.startswith('ecx, '):
                unit['len'] = int(i.op_str.split(', ')[1], 0)
            elif i.mnemonic == 'mov' and m_imm:
                slots[int(m_imm.group(1), 0)] = ('len', int(m_imm.group(2), 0))
            elif i.mnemonic == 'mov' and m_reg:
                slots[int(m_reg.group(1), 0)] = ('ptr', pending)
            elif i.mnemonic == 'add' and i.op_str.startswith('rsi, '):
                add = int(i.op_str.split(', ')[1], 0)
            elif i.mnemonic == 'mov' and re.fullmatch(r'r[a-z0-9]+, qword ptr \[rsi \+ 0x1[08]\]', i.op_str):
                loads.add(int(i.op_str[-5:-1], 16))
            elif i.mnemonic == 'call':
                call = int(i.op_str, 16)
            elif i.mnemonic == 'jmp' and not i.op_str.startswith('r'):
                if call is None:  # shared tail: follow it to its call
                    t = at[int(i.op_str, 16)]
                    while ins[t].mnemonic != 'call':
                        t += 1
                    call = int(ins[t].op_str, 16)
                break
            elif i.mnemonic == 'ret':
                break
            j += 1

        def text(off):
            p, n = slots.get(off), slots.get(off + 8)
            require(p and n and p[0] == 'ptr' and n[0] == 'len', f'arm {k}: slot {off:#x} incomplete')
            return node.read(p[1], n[1]).decode('utf-8')

        require(text(0x8) == 'Action' and text(0x28) == 'type', f'arm {k}: tagged serializer constants')
        unit_name = node.read(unit['ptr'], unit['len']).decode('utf-8') if 'ptr' in unit else ''
        if unit_name:
            kind = 'unit-struct'
            require(call == UNIT_STRUCT, f'arm {k}: unit arm must reach serialize_unit_struct')
        elif k == NICHE_INDEX:
            kind = 'niche'
            require(add == 0, 'niche payload must start at +0')
        elif loads == {0x10, 0x18}:
            kind = 'string-field'
        elif add == 8:
            kind = 'call'
        else:
            require(add == 0, f'arm {k}: unexpected payload offset {add}')
            kind = 'zst-call'
        rows.append({'index': str(k), 'tag': 'niche' if k == NICHE_INDEX else hex(TAG_BASE + k),
                     'arm_va': hex(arm), 'variant_ident': text(0x18), 'wire_name': text(0x38),
                     'kind': kind, 'callee_va': hex(call), 'unit_name': unit_name})
    return rows


def crosswalk_rows() -> list[tuple]:
    src = (ROOT / 'src/action-wire/src/variants.rs').read_text(encoding='utf-8')
    return re.findall(r'ActionVariantInfo \{ index: (\d+), canonical_tag: (0x[0-9a-f]+), '
                      r'variant_name: "([^"]+)", wire_name: "([^"]+)" \}', src)


def check_tables(node: Node) -> dict:
    committed = gen_source.load(PACKET / 'arms.tsv')
    derived = derive_arms(node)
    require(derived == committed, 'arms.tsv differs from the table re-derived from node #115')
    require(gen_source.render(committed) == (PACKET / 'action_serialize.rs').read_text(encoding='utf-8'),
            'action_serialize.rs is not render(arms.tsv)')
    xw = crosswalk_rows()
    require(len(xw) == ARMS, 'variants.rs crosswalk row count')
    for (idx, tag, name, wire), row in zip(xw, committed):
        require((int(idx), int(tag, 16), name, wire) ==
                (int(row['index']), TAG_BASE + int(row['index']), row['variant_ident'], row['wire_name']),
                f'variants.rs disagrees with 0x36b1600 arm {row["index"]}')
    kinds = {}
    for r in committed:
        kinds[r['kind']] = kinds.get(r['kind'], 0) + 1
    return {'rows': committed, 'kinds': kinds}


def noop_message(rows: list[dict]) -> bytes:
    """Named MessagePack of Action::Noop along arm 0 -> 0x471c040: fixmap(1), tag, wire name."""
    row = rows[0]
    require((row['variant_ident'], row['kind'], row['unit_name']) == ('Noop', 'unit-struct', 'NoopAction'),
            'arm 0 is not the Noop unit struct')
    tag, wire = b'type', row['wire_name'].encode()
    return bytes([0x81, 0xA0 | len(tag)]) + tag + bytes([0xA0 | len(wire)]) + wire


def noop_vectors(rows: list[dict]) -> list[dict]:
    """Connection ids and EIP-712 Agent digests for the synthetic noop inputs."""
    from action_wire_signing_digest_115 import keccak256
    message = noop_message(rows)
    source = (PACKET / 'action_serialize.rs').read_text(encoding='utf-8')
    require(f'("noop", Action::Noop(NoopAction), "{message.hex()}")' in source,
            'rebuild driver does not assert the noop encoding')
    domain = keccak256(keccak256(b'EIP712Domain(string name,string version,uint256 chainId,address '
                                 b'verifyingContract)') + keccak256(b'Exchange') + keccak256(b'1')
                       + (1337).to_bytes(32, 'big') + bytes(32))
    agent = keccak256(b'Agent(string source,bytes32 connectionId)')
    out = []
    for chain in range(4):
        for vault in (0, 1):
            for expiry in (0, 1):
                pre = (message + NONCE.to_bytes(8, 'big') + (b'\x01' + VAULT_ADDRESS if vault else b'\x00')
                       + (b'\x00' + EXPIRY.to_bytes(8, 'big') if expiry else b''))
                cid = keccak256(pre)
                src = 'a' if chain == 3 else 'b'
                digest = keccak256(b'\x19\x01' + domain + keccak256(agent + keccak256(src.encode()) + cid))
                out.append({'chain': str(chain), 'vault': str(vault), 'expiry': str(expiry), 'source': src,
                            'preimage': pre.hex(), 'connection_id': cid.hex(), 'digest': digest.hex()})
    return out


def write_tsv(path: Path, columns: list[str], rows: list[dict]) -> None:
    lines = ['\t'.join(columns)] + ['\t'.join(r[c] for c in columns) for r in rows]
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def read_tsv(path: Path) -> list[dict]:
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def check_vectors(rows: list[dict]) -> int:
    vectors = noop_vectors(rows)
    require(read_tsv(PACKET / 'vectors.tsv') == vectors, 'vectors.tsv differs from the recomputed vectors')
    keys = ('chain', 'vault', 'expiry', 'source', 'connection_id', 'digest')
    signing = [{k: r[k] for k in keys} for r in read_tsv(SIGNING)]
    require([{k: v[k] for k in keys} for v in vectors] == signing,
            'noop vectors differ from RE-005-node115-action-signing/noop.tsv')
    from action_wire_signing_digest_115 import keccak256
    rejected = 0
    ids = {r['connection_id'] for r in signing}
    for v in vectors:  # nonce 42 -> 43, flipped vault flag, "noop" -> "Noop"
        pre = bytearray.fromhex(v['preimage'])
        pre[11 + 7] ^= 1
        rejected += keccak256(bytes(pre)).hex() not in ids
        pre = bytearray.fromhex(v['preimage'])
        pre[19] ^= 1
        rejected += keccak256(bytes(pre)).hex() not in ids
        pre = bytearray.fromhex(v['preimage'])
        pre[7] ^= 0x20
        rejected += keccak256(bytes(pre)).hex() not in ids
    require(rejected == 3 * len(vectors), 'a corrupted noop preimage reproduced a recorded connection id')
    return rejected


# ---------------------------------------------------------------- objects

def parse_object(path: Path, defs: dict) -> list[dict]:
    """STT_FUNC bodies with their relocations; global definitions are added to defs."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return []
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    secs = []
    for i in range(shnum):
        name, typ, _, _, off, size, link, info, _, entsize = struct.unpack_from(
            '<IIQQQQIIQQ', data, shoff + i * shentsize)
        secs.append({'name_off': name, 'type': typ, 'offset': off, 'size': size, 'link': link,
                     'info': info, 'entsize': entsize})
    names = secs[shstrndx]['offset']
    for s in secs:
        s['name'] = data[names + s['name_off']:].split(b'\0', 1)[0].decode()
        s['data'] = data[s['offset']:s['offset'] + s['size']] if s['type'] != 8 else b''
    symtab = next((s for s in secs if s['type'] == 2), None)
    if symtab is None:
        return []
    strtab = secs[symtab['link']]['offset']
    relas = {}
    syms = []
    for i in range(symtab['size'] // 24):
        n, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, symtab['offset'] + 24 * i)
        sym = {'name': data[strtab + n:].split(b'\0', 1)[0].decode('utf-8', 'replace'),
               'type': info & 0xF, 'shndx': shndx, 'value': value, 'size': size,
               'section': secs[shndx]['name'] if 0 < shndx < len(secs) else '',
               'secs': secs, 'relas': relas}
        syms.append(sym)
        if info >> 4 == 1 and 0 < shndx < len(secs) and sym['name']:  # STB_GLOBAL definitions
            require(sym['name'] not in defs, f'duplicate global {sym["name"]}')
            defs[sym['name']] = sym
    for s in secs:
        if s['type'] == 4:
            relas[s['info']] = [{'offset': o, 'kind': i & 0xFFFFFFFF, 'sym': syms[i >> 32], 'addend': a}
                                for o, i, a in struct.iter_unpack('<QQq', s['data'])]
    out = []
    for sym in syms:
        if sym['type'] != 2 or not sym['size'] or not 0 < sym['shndx'] < len(secs):
            continue
        sec = secs[sym['shndx']]
        lo, hi = sym['value'], sym['value'] + sym['size']
        out.append({'symbol': sym['name'], 'object': path.name, 'section': sec['name'], 'shndx': sym['shndx'],
                    'value': sym['value'], 'body': sec['data'][lo:hi], 'defs': defs, 'secs': secs, 'relas': relas,
                    'relocs': sorted(({**r, 'offset': r['offset'] - lo} for r in relas.get(sym['shndx'], [])
                                      if lo <= r['offset'] < hi), key=lambda r: r['offset'])})
    return out


def build_functions(build: Path) -> list[dict]:
    funcs, defs = [], {}
    for p in sorted(glob.glob(str(build / '*.rcgu.o'))):
        funcs.extend(parse_object(Path(p), defs))
    return funcs


def pick(funcs, parts, length=None):
    hits = [f for f in funcs if all(p in f['symbol'] for p in parts)
            and (length is None or len(f['body']) == length)]
    require(len(hits) == 1, f'expected one compiled {parts}, found {len(hits)}')
    return hits[0]


def plain(relocs):
    return [{'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend']} for r in relocs]


def crate_path(path: bytes) -> str:
    """`<crate>/src/<file>` of a dependency source path, without a `-<version>` directory suffix."""
    parts = path.decode().split('/')
    require(len(parts) >= 3 and parts[-2] == 'src', f'unexpected source path {path!r}')
    return '/'.join([re.sub(r'-\d+\.\d+\.\d+$', '', parts[-3])] + parts[-2:])


def compiled_location(sym: dict, ref_off: int) -> tuple[bytes, int, int]:
    """core::panic::Location object of a compiled .data.rel.ro section: (file, line, col)."""
    sec = sym['secs'][sym['shndx']]
    require(sym['type'] == 1 and sym['size'] == 24 and ref_off == sym['value'], 'Location object shape')
    ptrs = [r for r in sym['relas'].get(sym['shndx'], []) if ref_off <= r['offset'] < ref_off + 24]
    require(len(ptrs) == 1 and ptrs[0]['offset'] == ref_off and ptrs[0]['kind'] == 1, 'Location file pointer')
    length, line, col = struct.unpack_from('<QII', sec['data'], ref_off + 8)
    s = ptrs[0]['sym']
    lo = s['value'] + ptrs[0]['addend']
    return s['secs'][s['shndx']]['data'][lo:lo + length], line, col


def resolve(node: Node, fn: dict, start: int, tbody: bytes) -> tuple[list, dict | None]:
    """Bind every compiled relocation to the node #115 address its target bytes encode."""
    resolved, table = [], None
    for r in fn['relocs']:
        off, kind, add, sym = r['offset'], r['kind'], r['addend'], r['sym']
        dest = start + off - add + struct.unpack_from('<i', tbody, off)[0]
        entry = {'offset': off, 'kind': kind, 'addend': add, 'symbol': sym['name'] or sym['section'],
                 'target_va': hex(dest)}
        if not sym['section']:  # defined in another codegen unit, or outside the build
            sym = fn['defs'].get(sym['name'], sym)
        sec = sym['secs'][sym['shndx']] if 0 < sym['shndx'] < len(sym['secs']) else None
        if kind in GOT_KINDS:
            require(dest in node.got and node.got[dest] in node.frames, f'GOT slot {dest:#x}')
            entry.update(binding='got', got_target_va=hex(node.got[dest]))
        elif kind == 4 and not sym['section'] and node.plt_symbol(dest) == sym['name']:
            entry.update(binding='plt')  # external symbol reached through its .plt stub
        elif kind == 4 or (kind == 2 and (sym['type'] == 2 or sym['section'].startswith('.text'))):
            require(dest in node.frames, f'callee {dest:#x} of {entry["symbol"]} is not an FDE start')
            entry.update(binding='call')
        elif kind == 2 and sec is not None and sec['name'].startswith('.rodata'):
            ref_off = sym['value'] + add + 4
            table_relas = sym['relas'].get(sym['shndx'], [])
            if table_relas:  # jump table: entries are PC32 against this function's own section
                require(dest + add + 4 == TABLE, 'jump table address')
                offsets = []
                for k, tr in enumerate(sorted(table_relas, key=lambda x: x['offset'])):
                    require(tr['offset'] == ref_off + 4 * k and tr['kind'] == 2
                            and tr['sym']['section'] == fn['section'], 'jump-table relocation shape')
                    offsets.append(tr['sym']['value'] - fn['value'] + tr['addend'] - 4 * k)
                table = {'va': hex(TABLE), 'entries': len(offsets), 'arm_offsets': offsets}
                entry.update(binding='jump-table')
            else:
                if sym['type'] == 1 and sym['size']:
                    stop = sym['value'] + sym['size']
                elif sec['name'].startswith('.rodata.cst'):
                    stop = ref_off + sec['entsize']
                else:
                    stop = sec['size']
                literal = sec['data'][ref_off:stop]
                require(literal and node.read(dest + add + 4, len(literal)) == literal,
                        f'rodata literal at {dest + add + 4:#x}')
                entry.update(binding='rodata', referenced_va=hex(dest + add + 4), literal_hex=literal.hex())
        elif kind == 2 and sec is not None and sec['name'].startswith('.data.rel.ro'):
            file, line, col = compiled_location(sym, sym['value'] + add + 4)
            loc = node.location(dest + add + 4)
            require(loc is not None and loc[1:] == (line, col) and crate_path(loc[0]) == crate_path(file),
                    f'panic Location at {dest + add + 4:#x}')
            entry.update(binding='panic-location', referenced_va=hex(dest + add + 4), file=loc[0].decode(),
                         compiled_file=crate_path(file), line=line, col=col)
        else:
            raise AssertionError(f'unclassified relocation {entry} against {sym["section"]!r}')
        resolved.append(entry)
    return resolved, table


def callers(node: Node, start: int) -> list[dict]:
    import numpy as np
    text = node.by_name['.text']
    code = np.frombuffer(node.data[text['offset']:text['offset'] + text['size']], dtype=np.uint8)
    idx = np.nonzero(code[:-4] == 0xE8)[0]
    disp = (code[idx + 1].astype(np.int64) | code[idx + 2].astype(np.int64) << 8
            | code[idx + 3].astype(np.int64) << 16 | code[idx + 4].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    sites = idx[idx + 5 + disp + text['address'] == start] + text['address']
    return [{'site_va': hex(int(s))} for s in sites]


def caller_ok(node: Node, site: int, callee: int) -> int:
    """Decode the FDE that holds a call site; the site must be a decoded call to callee."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    owner = [f for f in node.frames.values() if f['start'] <= site < f['end']]
    require(len(owner) == 1, f'call site {site:#x} outside one FDE')
    f = owner[0]
    for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(node.read(f['start'], f['end'] - f['start']), f['start']):
        if i.address == site:
            require(i.mnemonic == 'call' and int(i.op_str, 16) == callee, f'site {site:#x} is not a call')
            return f['start']
    raise AssertionError(f'call site {site:#x} does not start an instruction')


def lsda_bytes(fn: dict) -> bytes | None:
    name = '.gcc_except_table' + fn['section'][len('.text'):]
    hits = [i for i, s in enumerate(fn['secs']) if s['name'] == name]
    if len(hits) != 1:
        return None
    require(hits[0] not in fn['relas'], 'LSDA with relocations is not compared')
    return fn['secs'][hits[0]]['data']


def entry_context_header() -> dict:
    return {**ENTRY_CONTEXT, 'fragment': 'entry_context.rs',
            'fragment_sha256': sha((PACKET / 'entry_context.rs').read_bytes())}


def cgu_placement(funcs: list[dict]) -> dict:
    """Codegen units holding serialize_entry, the write_str instances and do_reserve_and_handle."""
    parts = {'serialize_entry': 'SerializeMap15serialize_entry', 'write_str': '3rmp6encode3str9write_str17h',
             'do_reserve_and_handle': '21do_reserve_and_handle17h'}
    return {k: sorted('cgu.' + re.search(r'-cgu\.(\d+)\.', f['object']).group(1)
                      for f in funcs if v in f['symbol']) for k, v in parts.items()}


def build_profile(node: Node, funcs: list[dict]) -> list[dict]:
    """Every compiled instance of each PROFILE function: size and codegen unit, and whether any instance
    is relocation-qualified against the node #115 FDE."""
    text = node.by_name['.text']
    shift = text['offset'] - text['address']
    out = []
    for name, start, parts in PROFILE:
        end = node.frames[start]['end']
        tbody = node.data[start + shift:end + shift]
        hits = sorted((f for f in funcs if all(p in f['symbol'] for p in parts)),
                      key=lambda f: (len(f['body']), f['object']))
        require(all(f['object'].startswith('re005_action_serialize.re005_action_serialize.') for f in hits),
                f'{name}: instance outside the comparison crate')
        matched = any(len(f['body']) == len(tbody) and
                      byte_progress.compare(f['body'], tbody, plain(f['relocs']))['relocation_qualified']
                      for f in hits)
        out.append({'start_va': hex(start), 'function': name, 'target_bytes': end - start,
                    'compiled': [{'bytes': len(f['body']),
                                  'cgu': 'cgu.' + re.search(r'-cgu\.(\d+)\.', f['object']).group(1)} for f in hits],
                    'matched': matched})
    return out


def profile_rows(profile: list[dict], cgus: int) -> list[dict]:
    return [{'codegen_units': str(cgus), 'start_va': p['start_va'], 'function': p['function'],
             'target_bytes': str(p['target_bytes']),
             'compiled': ','.join(f'{c["bytes"]}@{c["cgu"]}' for c in p['compiled']) or '-',
             'matched': 'yes' if p['matched'] else 'no'} for p in profile]


def check_profiles(doc: dict) -> dict:
    """The committed builds: which noop-path functions each one reproduces."""
    profiles = doc['build_profiles']
    require(sorted(profiles) == sorted(BUILDS), 'build profiles')
    every = [hex(start) for _, start, _ in PROFILE]
    hit = {}
    for name, prof in profiles.items():
        require([p['start_va'] for p in prof] == every and all(p['compiled'] for p in prof), f'{name} profile rows')
        hit[name] = {p['start_va'] for p in prof if p['matched']}
    for spec in SPECS:  # each claimed record comes from a build that reproduces it
        require(hex(spec['start']) in hit[spec.get('build', 'main')], f'{spec["id"]} not matched in its build')
    # 16 CGUs: everything except serialize_entry (222 B) and ReassessFees (198 B).
    require(hit['main'] == set(every) - {ENTRY, hex(UNMATCHED[0]['start'])}, 'main build profile')
    # 5 CGUs: serialize_entry, but neither its caller 0x471c040 nor either write_str callee.
    require(ENTRY in hit['entry-context'] and not hit['entry-context'] & {ENTRY_CALLER, *ENTRY_CALLEES},
            'entry-context build profile')
    return hit


def check_sweep(doc: dict, rows: list[dict]) -> list[int]:
    """cgu_sweep.tsv: the entry-context source at 1-16 and 32 codegen units (cgu_sweep.sh)."""
    by = {}
    for r in rows:
        require(list(r) == SWEEP_COLUMNS, 'sweep columns')
        by.setdefault(int(r['codegen_units']), []).append(r)
    require(sorted(by) == SWEEP_CGUS, 'sweep codegen-unit counts')
    every = [hex(start) for _, start, _ in PROFILE]
    entry_hits = []
    for n, rs in sorted(by.items()):
        require([r['start_va'] for r in rs] == every, f'sweep rows at {n} codegen units')
        hit = {r['start_va'] for r in rs if r['matched'] == 'yes'}
        if ENTRY in hit:
            entry_hits.append(n)
        # No tested build reproduces serialize_entry together with its caller or a write_str callee.
        require(not (ENTRY in hit and hit & {ENTRY_CALLER, *ENTRY_CALLEES}), f'sweep row {n}: consistent build')
    require(by[5] == profile_rows(doc['build_profiles']['entry-context'], 5), 'sweep row 5 is not the entry-context build')
    return entry_hits


def cgu_name_order(build: Path) -> dict:
    """Adjacent function pairs, in emission (section-header) order, whose mangled names descend, over the
    comparison crate's codegen-unit objects of one build."""
    objects = pairs = descending = 0
    for p in sorted(glob.glob(str(build / 're005_action_serialize.re005_action_serialize.*-cgu.*.rcgu.o'))):
        names = [f['symbol'] for f in sorted(parse_object(Path(p), {}), key=lambda f: (f['shndx'], f['value']))]
        objects += 1
        pairs += max(len(names) - 1, 0)
        descending += sum(b < a for a, b in zip(names, names[1:]))
    return {'objects': objects, 'adjacent_pairs': pairs, 'descending_pairs': descending}


def is_visit_u8(node: Node, start: int) -> bool:
    """serde's default Visitor::visit_u8 -> visit_u64 -> Err(invalid_type(Unexpected::Unsigned(v), &self))
    with rmp_serde's decode::Error: widen the u8, build Unexpected::Unsigned, format the invalid-type template,
    call Error::custom, store the Err tag."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    end = node.frames[start]['end']
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(node.read(start, end - start), start))
    if not ins or ins[-1].address + ins[-1].size != end:
        return False
    ops = [(i.mnemonic, i.op_str) for i in ins]
    leas = set()
    for i in ins:
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        if i.mnemonic == 'lea' and m:
            leas.add(i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1))
    return (('movzx', 'eax, sil') in ops and ('mov', 'qword ptr [rsp + 0x40], rax') in ops
            and ('mov', 'byte ptr [rsp + 0x38], 1') in ops  # Unexpected::Unsigned (variant 1) and its u64
            and INVALID_TYPE_FMT in leas
            and node.read(INVALID_TYPE_FMT, len(INVALID_TYPE_TEMPLATE)) == INVALID_TYPE_TEMPLATE
            and [int(i.op_str, 16) for i in ins if i.mnemonic == 'call'] == [DE_ERROR_CUSTOM]
            and DE_ERROR_CUSTOM in node.frames and ('mov', 'byte ptr [rbx], 1') in ops and ops[-1] == ('ret', ''))


def insn_multiset(body: bytes) -> dict:
    """Instructions of a body with branch and call targets dropped (layout-independent)."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    out = {}
    for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0):
        key = (i.mnemonic,) if i.mnemonic.startswith('j') or i.mnemonic == 'call' else (i.mnemonic, i.op_str)
        out[key] = out.get(key, 0) + 1
    return out


class UnfilledRows(dict):
    """Registry rows by id, each read as it was before packets filled its relocation fields from node #115."""

    def __getitem__(self, key):
        return unfilled(super().__getitem__(key))

    def get(self, key, default=None):
        return self[key] if key in self else default


def check_reassess_layout(reassess: dict, registry: dict) -> bytes:
    """The 201 B ReassessFees body registered by RE-005-i3912-tagged-arm-reassess-fees against this packet's
    198 B stand-in body: same calls, same instructions plus one duplicated `mov [rbx], rbp` tag store."""
    w = registry[REASSESS_WINDOW]
    theirs = (ROOT / w['source']['path']).read_bytes()[w['source']['offset']:][:w['end'] - w['start']]
    require(sha(theirs) == w['source']['body_sha256'], f'{REASSESS_WINDOW} source body')
    mine = bytes.fromhex(reassess['compiled_hex'])
    calls = reassess['compiled_call_offsets']

    def related(a: bytes, b: bytes) -> bool:
        ma, mb = insn_multiset(a), insn_multiset(b)
        extra = {k: mb.get(k, 0) - ma.get(k, 0) for k in set(ma) | set(mb)}
        return (len(b) == len(a) + 3 and b[:76] == a[:76] and b[-18:] == a[-18:]
                and all(b[k - 1] == 0xE8 for k in calls)
                and {k: v for k, v in extra.items() if v} == {('mov', 'qword ptr [rbx], rbp'): 1})
    require(related(mine, theirs), 'ReassessFees bodies differ by more than one duplicated tag store')
    flipped = bytearray(theirs)
    flipped[60] ^= 1  # inside the shared prefix
    require(not related(mine, mine) and not related(mine, bytes(flipped)), 'ReassessFees layout control accepted')
    return theirs


def check_name_order(node: Node, doc: dict, registry: dict) -> tuple[list, list]:
    """Mangled names of the named windows from 0x41b1ac0 to the write_str pair, in address order."""
    require(node.frames[VISIT_U8]['end'] == VISIT_U8_END and is_visit_u8(node, VISIT_U8), '0x41c5410 is not visit_u8')
    names = []
    for wid, start, end, prefix in NAME_ORDER_115:
        require(node.frames[start]['end'] == end, f'{start:#x} FDE extent')
        if wid is None:
            label = next(r['compiled_symbol'] for r in doc['records'] if r['start'] == start)
        else:
            w = registry.get(wid, {})
            require((w.get('target'), w.get('start'), w.get('end')) == ('node115', start, end), f'{wid} extent')
            label = w.get('label', '')
        m = re.search(r'_ZN[0-9A-Za-z_$.]+', label)
        require(m is not None and m.group(0).startswith(prefix), f'{start:#x} is not labelled {prefix}')
        names.append((start, prefix))
    steps = [(a[0], b[0]) for a, b in zip(names, names[1:]) if b[1] < a[1]]
    require(steps == [(0x41C3B90, VISIT_U8)], f'name-order steps {steps}')
    gap = sorted(s for s in node.frames if NAME_ORDER_115[2][2] <= s < VISIT_U8)
    return steps, gap


def same_shape_fdes(node: Node, body: bytes, offsets: list[int]) -> list[dict]:
    """node #115 FDEs of len(body) equal to body outside the rel32 call fields at offsets."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    masked = {k for off in offsets for k in range(off, off + 4)}
    keep = [k for k in range(len(body)) if k not in masked]
    text = node.by_name['.text']
    shift = text['offset'] - text['address']
    out = []
    for start, f in sorted(node.frames.items()):
        if f['end'] - start != len(body):
            continue
        tbody = node.data[start + shift:f['end'] + shift]
        if any(tbody[k] != body[k] for k in keep):
            continue
        calls = {i.address - start: int(i.op_str, 16) for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(tbody, start)
                 if i.mnemonic == 'call' and i.size == 5}
        if not all(off - 1 in calls and calls[off - 1] in node.frames for off in offsets):
            continue
        sites = callers(node, start)
        for x in sites:
            x['fde_start'] = hex(caller_ok(node, int(x['site_va'], 16), start))
        out.append({'start_va': hex(start), 'end_va': hex(f['end']),
                    'callees': [hex(calls[off - 1]) for off in offsets], 'caller_sites': sites})
    return out


def generate(build: Path) -> None:
    node = Node()
    tables = check_tables(node)
    funcs = {name: [build_functions(build / rep) for rep in reps] for name, reps in BUILDS.items()}
    b1, b2 = funcs['main']
    text = node.by_name['.text']
    shift = text['offset'] - text['address']
    rebuilt, records, jump = bytearray(), [], None
    for spec in SPECS:
        start, end = spec['start'], spec['end']
        fde = node.frames[start]
        require(fde['end'] == end, f'FDE extent {start:#x}')
        tbody = node.data[start + shift:end + shift]
        c1, c2 = funcs[spec.get('build', 'main')]
        fn, fn2 = pick(c1, spec['symbol'], end - start), pick(c2, spec['symbol'], end - start)
        require(fn['body'] == fn2['body'] and plain(fn['relocs']) == plain(fn2['relocs']),
                f'rebuilds differ for {spec["id"]}')
        relocs = plain(fn['relocs'])
        cmp = byte_progress.compare(fn['body'], tbody, relocs)
        require(cmp['relocation_qualified'], f'{spec["id"]} is not relocation-qualified')
        resolved, table = resolve(node, fn, start, tbody)
        if table:
            jump = table
        lsda = None
        if fde['lsda'] is not None:
            compiled = lsda_bytes(fn)
            require(compiled is not None and node.read(fde['lsda'], len(compiled)) == compiled,
                    f'LSDA of {start:#x} differs')
            lsda = {'va': hex(fde['lsda']), 'bytes': len(compiled), 'hex': compiled.hex()}
        sites = callers(node, start)
        for s in sites:
            s['fde_start'] = hex(caller_ok(node, int(s['site_va'], 16), start))
        record = {k: spec[k] for k in ('id', 'label', 'component')}
        for k in ('dependency', 'build'):
            if k in spec:
                record[k] = spec[k]
        record.update({
            'target': 'node115', 'start': start, 'end': end, 'start_va': hex(start), 'end_va': hex(end),
            'length': end - start, 'lsda': lsda, 'source_offset': len(rebuilt),
            'source_body_sha256': sha(fn['body']), 'target_body_sha256': sha(tbody),
            'compiled_symbol': fn['symbol'], 'relocations': relocs, 'resolved_relocations': resolved,
            'caller_sites': sites, 'comparison': cmp})
        rebuilt.extend(fn['body'])
        records.append(record)
    unmatched = []
    for u in UNMATCHED:
        fn = pick(b1, u['symbol'])
        require(pick(b2, u['symbol'])['body'] == fn['body'], 'unmatched rebuilds differ')
        require(node.frames[u['start']]['end'] == u['end'], 'unmatched FDE extent')
        tbody = node.data[u['start'] + shift:u['end'] + shift]
        require(len(fn['body']) != len(tbody), 'unmatched entry now has equal extents')
        entry = {'start_va': hex(u['start']), 'end_va': hex(u['end']), 'target_bytes': len(tbody),
                 'target_body_sha256': sha(tbody), 'compiled_symbol': fn['symbol'],
                 'compiled_bytes': len(fn['body']), 'compiled_body_sha256': sha(fn['body']), 'note': u['note']}
        if u.get('same_shape'):
            offsets = [r['offset'] for r in fn['relocs']]
            require(all(r['kind'] == 4 for r in fn['relocs']), 'same-shape check expects call relocations only')
            entry.update(compiled_hex=fn['body'].hex(), compiled_call_offsets=offsets,
                         same_shape_fdes=same_shape_fdes(node, fn['body'], offsets))
        unmatched.append(entry)
    profiles, name_order = {}, {}
    for name, (f1, f2) in funcs.items():
        profiles[name] = build_profile(node, f1)
        require(build_profile(node, f2) == profiles[name], f'{name} rebuilds profile differently')
        name_order[name] = cgu_name_order(build / BUILDS[name][0])
        require(cgu_name_order(build / BUILDS[name][1]) == name_order[name], f'{name} rebuilds order differently')
    (PACKET / 'rebuilt.bin').write_bytes(bytes(rebuilt))
    write_tsv(PACKET / 'vectors.tsv', VECTOR_COLUMNS, noop_vectors(tables['rows']))
    doc = {
        'work_item': WORK_ITEM, 'task': 'RE-005', 'issue': 3912, 'target_binary': TARGET_REL,
        'target_sha256': TARGET_SHA256, 'toolchain': TOOLCHAIN, 'flags': FLAGS, 'dependencies': DEPENDENCIES,
        'source': 'action_serialize.rs', 'source_sha256': sha((PACKET / 'action_serialize.rs').read_bytes()),
        'entry_context': entry_context_header(),
        'rebuilt_sha256': sha(bytes(rebuilt)), 'rebuilt_bytes': len(rebuilt),
        'arm_kinds': tables['kinds'], 'jump_table': jump, 'records': records, 'unmatched': unmatched,
        'build_profiles': profiles, 'cgu_name_order': name_order, 'summary': summary(records)}
    (PACKET / 'records.json').write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    (PACKET / 'windows.json').write_text(json.dumps(registry_windows(doc), indent=2) + '\n', encoding='utf-8')
    print(f'generated records.json and rebuilt.bin ({len(rebuilt)} B) from {build}')


def registry_windows(doc: dict) -> dict:
    """research/byte-windows.json entries for the matched FDEs (schema of that registry)."""
    rec_rel, bin_rel = f'research/work-items/{WORK_ITEM}/records.json', f'research/work-items/{WORK_ITEM}/rebuilt.bin'
    windows, registered = [], []
    for idx, (spec, r) in enumerate(zip(SPECS, doc['records'])):
        if 'registered_as' in spec:
            registered.append({'record': r['id'], 'registered_id': spec['registered_as'],
                               'start': r['start'], 'end': r['end']})
            continue
        w = {'id': r['id'], 'label': r['label'], 'component': r['component']}
        if 'dependency' in r:
            w['dependency'] = r['dependency']
        w.update({'target': 'node115', 'start': r['start'], 'end': r['end'],
                  'target_body_sha256': r['target_body_sha256'],
                  'source': {'path': bin_rel, 'encoding': 'binary', 'offset': r['source_offset'],
                             'body_sha256': r['source_body_sha256']},
                  'source_kind': spec['source_kind'], 'boundary_basis': spec['boundary_basis'],
                  'evidence': rec_rel, 'relocations': {'path': rec_rel, 'pointer': ['records', idx, 'relocations']}})
        windows.append(w)
    return {'schema_version': 1, 'work_item': WORK_ITEM, 'target': 'node115',
            'note': ('Entries this packet registers inline in research/byte-windows.json; verify.py requires the '
                     'registry to hold each one unchanged. already_registered lists records whose extent and '
                     'digest other packets had already registered.'),
            'evidence_sha256': {rel: sha((ROOT / rel).read_bytes()) for rel in (rec_rel, bin_rel)},
            'already_registered': registered, 'windows': windows}


def summary(records):
    bindings = {}
    for r in records:
        for x in r['resolved_relocations']:
            bindings[x['binding']] = bindings.get(x['binding'], 0) + 1
    return {'fdes': len(records), 'total_bytes': sum(r['length'] for r in records),
            'relocation_qualified_fdes': sum(r['comparison']['relocation_qualified'] for r in records),
            'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
            'non_relocation_bytes': sum(r['comparison']['non_relocation_bytes'] for r in records),
            'equal_non_relocation_bytes': sum(r['comparison']['equal_non_relocation_bytes'] for r in records),
            'total_relocations': sum(len(r['relocations']) for r in records), 'bindings': bindings}


# ---------------------------------------------------------------- verify

def binding_holds(node: Node, x: dict, dest: int, doc: dict) -> bool:
    if x['binding'] == 'got':
        return node.got.get(dest) == int(x['got_target_va'], 16)
    if x['binding'] == 'call':
        return dest in node.frames
    if x['binding'] == 'plt':
        return node.plt_symbol(dest) == x['symbol']
    if x['binding'] == 'jump-table':
        return dest + x['addend'] + 4 == int(doc['jump_table']['va'], 16)
    if x['binding'] == 'panic-location':
        loc = node.location(dest + x['addend'] + 4)
        return (loc is not None and loc[0] == x['file'].encode() and loc[1:] == (x['line'], x['col'])
                and crate_path(loc[0]) == x['compiled_file'])
    lit = bytes.fromhex(x['literal_hex'])
    ref = dest + x['addend'] + 4
    try:
        return node.read(ref, len(lit)) == lit
    except ValueError:
        return False


def verify(build: Path | None) -> None:
    node = Node()
    tables = check_tables(node)
    rows = tables['rows']
    doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'), object_pairs_hook=_strict_object_pairs_225_0304)
    rebuilt = (PACKET / 'rebuilt.bin').read_bytes()
    require(doc['target_sha256'] == TARGET_SHA256 and doc['flags'] == FLAGS
            and doc['entry_context'] == entry_context_header(), 'records header')
    require(sha(rebuilt) == doc['rebuilt_sha256'] and len(rebuilt) == doc['rebuilt_bytes'], 'rebuilt.bin')
    require(doc['source_sha256'] == sha((PACKET / 'action_serialize.rs').read_bytes()), 'source digest')
    require(doc['arm_kinds'] == tables['kinds'], 'arm kinds')
    require([r['id'] for r in doc['records']] == [s['id'] for s in SPECS], 'record ids')
    text = node.by_name['.text']
    shift = text['offset'] - text['address']
    counts = {'flips': 0, 'shifts': 0, 'truncations': 0, 'literals': 0, 'locations': 0, 'table': 0, 'arms': 0}
    symbol_va = {}
    for spec, rec in zip(SPECS, doc['records']):
        start, end = spec['start'], spec['end']
        require((rec['start'], rec['end'], rec['component'], rec.get('dependency'), rec.get('build')) ==
                (start, end, spec['component'], spec.get('dependency'), spec.get('build')), f'{spec["id"]} header')
        fde = node.frames[start]
        require(fde['end'] == end, f'{spec["id"]} FDE extent')
        tbody = node.data[start + shift:end + shift]
        sbody = rebuilt[rec['source_offset']:rec['source_offset'] + rec['length']]
        require(sha(tbody) == rec['target_body_sha256'] and sha(sbody) == rec['source_body_sha256'],
                f'{spec["id"]} body digests')
        cmp = byte_progress.compare(sbody, tbody, rec['relocations'])
        require(cmp == rec['comparison'] and cmp['relocation_qualified']
                and not cmp['non_relocation_difference_offsets'], f'{spec["id"]} comparison')
        require(plain(rec['resolved_relocations']) == rec['relocations'], 'resolved relocation list')
        if fde['lsda'] is None:
            require(rec['lsda'] is None, 'unexpected LSDA record')
        else:
            lsda = bytes.fromhex(rec['lsda']['hex'])
            require(int(rec['lsda']['va'], 16) == fde['lsda'] and node.read(fde['lsda'], len(lsda)) == lsda,
                    f'{spec["id"]} LSDA bytes')
        masked = set()
        for x in rec['resolved_relocations']:
            off = x['offset']
            masked.update(range(off, off + 4))
            dest = start + off - x['addend'] + struct.unpack_from('<i', tbody, off)[0]
            require(dest == int(x['target_va'], 16) and binding_holds(node, x, dest, doc),
                    f'{spec["id"]}+{off}: binding')
            if x['binding'] in ('call', 'got', 'plt'):  # global code symbols bind to one address
                require(symbol_va.setdefault(x['symbol'], dest) == dest, f'{x["symbol"]} bound twice')
            require(not binding_holds(node, x, dest + 8, doc), f'{spec["id"]}+{off}: +8 shift accepted')
            counts['shifts'] += 1
            if x['binding'] == 'rodata':
                lit = bytearray.fromhex(x['literal_hex'])
                lit[0] ^= 1
                require(node.read(dest + x['addend'] + 4, len(lit)) != bytes(lit), 'mutated literal accepted')
                counts['literals'] += 1
            if x['binding'] == 'panic-location':
                require(not binding_holds(node, {**x, 'line': x['line'] + 1}, dest, doc), 'mutated Location accepted')
                counts['locations'] += 1
        free = [k for k in range(len(sbody)) if k not in masked]
        # Every non-relocation byte of the small FDEs; every 16th (plus the last) of the dispatcher.
        for k in (free if len(free) <= 1024 else free[::16] + free[-1:]):
            bad = bytearray(sbody)
            bad[k] ^= 1
            require(not byte_progress.compare(bytes(bad), tbody, rec['relocations'])['relocation_qualified'],
                    f'{spec["id"]}: flip at {k} accepted')
            counts['flips'] += 1
        try:
            byte_progress.compare(sbody[:-1], tbody, rec['relocations'])
        except ValueError:
            counts['truncations'] += 1
        else:
            raise AssertionError('truncated extent accepted')
        for s in rec['caller_sites']:
            require(caller_ok(node, int(s['site_va'], 16), start) == int(s['fde_start'], 16), 'caller site')
    # The jump table: compiled arm offsets against the node #115 table at 0x799f5c.
    jt = doc['jump_table']
    offsets = [TABLE + node.i32(TABLE + 4 * k) - DISPATCH for k in range(ARMS)]
    require(jt['entries'] == ARMS and jt['arm_offsets'] == offsets, 'jump table arm offsets')
    require([int(r['arm_va'], 16) - DISPATCH for r in rows] == offsets, 'arms.tsv arm addresses')
    for a in range(ARMS - 1):
        swapped = list(jt['arm_offsets'])
        swapped[a], swapped[a + 1] = swapped[a + 1], swapped[a]
        require(swapped != offsets, 'swapped arms accepted')
        counts['table'] += 1
    # Every payload callee named in arms.tsv is the address the compiled call binds to.
    for r in rows:
        parts = (('TaggedSerializer', 'serialize_unit_struct') if r['kind'] == 'unit-struct'
                 else (f'..{r["variant_ident"]}Action$', '9serialize17h'))
        bound = {va for name, va in symbol_va.items() if all(p in name for p in parts)}
        require(bound == {int(r['callee_va'], 16)}, f'arm {r["index"]}: callee binding {bound}')
        counts['arms'] += 1
    mutated = [dict(r) for r in rows]
    mutated[0]['variant_ident'], mutated[1]['variant_ident'] = rows[1]['variant_ident'], rows[0]['variant_ident']
    require(mutated != rows and gen_source.render(mutated) != gen_source.render(rows),
            'swapped arm table accepted')
    same_shape = []
    for u in doc['unmatched']:
        start, end = int(u['start_va'], 16), int(u['end_va'], 16)
        require(node.frames[start]['end'] == end and u['target_bytes'] == end - start
                and sha(node.data[start + shift:end + shift]) == u['target_body_sha256']
                and u['compiled_bytes'] != u['target_bytes'], 'unmatched record')
        if 'same_shape_fdes' in u:
            body = bytes.fromhex(u['compiled_hex'])
            require(sha(body) == u['compiled_body_sha256'], 'unmatched compiled body')
            found = same_shape_fdes(node, body, u['compiled_call_offsets'])
            require(found == u['same_shape_fdes'] and found and start not in {int(x['start_va'], 16) for x in found},
                    'same-shape FDEs')
            bad = bytearray(body)
            bad[next(k for k in range(len(body)) if all(not o <= k < o + 4 for o in u['compiled_call_offsets']))] ^= 1
            require(not same_shape_fdes(node, bytes(bad), u['compiled_call_offsets']), 'flipped shape accepted')
            same_shape.append((u, found))
    hit = check_profiles(doc)
    sweep = read_tsv(PACKET / 'cgu_sweep.tsv')
    entry_hits = check_sweep(doc, sweep)
    # Controls: a profile or sweep row claiming that serialize_entry's caller also matches is rejected.
    for va in (ENTRY_CALLER, *ENTRY_CALLEES):
        bad = json.loads(json.dumps(doc))
        next(p for p in bad['build_profiles']['entry-context'] if p['start_va'] == va)['matched'] = True
        bad_rows = [dict(r, matched='yes') if (r['codegen_units'], r['start_va']) == ('5', va) else r for r in sweep]
        for fn, args in ((check_profiles, (bad,)), (check_sweep, (bad, bad_rows))):
            try:
                fn(*args)
            except AssertionError:
                counts['profiles'] = counts.get('profiles', 0) + 1
            else:
                raise AssertionError(f'{fn.__name__} accepted a consistent build with {va}')
    placement = {}
    if build is not None:
        for name, reps in BUILDS.items():
            for rep in reps:
                funcs = build_functions(build / rep)
                placement.setdefault(name, cgu_placement(funcs))
                require(build_profile(node, funcs) == doc['build_profiles'][name], f'rebuild {rep} profile differs')
                require(cgu_name_order(build / rep) == doc['cgu_name_order'][name], f'rebuild {rep} name order differs')
                for spec, rec in zip(SPECS, doc['records']):
                    if spec.get('build', 'main') != name:
                        continue
                    fn = pick(funcs, spec['symbol'], rec['length'])
                    require(sha(fn['body']) == rec['source_body_sha256']
                            and plain(fn['relocs']) == rec['relocations'], f'rebuild {rep} differs for {spec["id"]}')
                if name != 'main':
                    continue
                for u in doc['unmatched']:
                    fn = pick(funcs, next(x['symbol'] for x in UNMATCHED if hex(x['start']) == u['start_va']))
                    require(sha(fn['body']) == u['compiled_body_sha256'], f'rebuild {rep} unmatched body')
    registry = UnfilledRows((w['id'], w) for w in byte_progress.load_registry(ROOT)['windows'])
    # Rebuilds lay out each codegen unit's functions in mangled-name order; node #115 breaks that order between
    # 0x41b1ac0 and the write_str pair (README). Controls: the FDEs on either side of 0x41c5410 are not visit_u8.
    order = doc['cgu_name_order']
    require(sorted(order) == sorted(BUILDS) and all(o['adjacent_pairs'] > 0 and o['descending_pairs'] == 0
                                                    for o in order.values()), 'rebuild name order')
    steps, gap = check_name_order(node, doc, registry)
    for other in (gap[-1], 0x41C5490):
        require(not is_visit_u8(node, other), f'{other:#x} accepted as visit_u8')
    same_source = []
    for spec, rec in zip(SPECS, doc['records']):
        if 'registered_as' in spec:
            w = registry.get(spec['registered_as'], {})
            require((w.get('target'), w.get('start'), w.get('end'), w.get('target_body_sha256')) ==
                    ('node115', rec['start'], rec['end'], rec['target_body_sha256']),
                    f'{spec["registered_as"]} is not the registered window of {rec["id"]}')
            if w.get('source', {}).get('body_sha256') == rec['source_body_sha256']:
                same_source.append(spec['start'])
    # 0x46d72c0 is matched and registered by another packet; its window must be this record's target FDE.
    reassess = next(u for u in doc['unmatched'] if u['start_va'] == hex(UNMATCHED[0]['start']))
    w = registry.get(REASSESS_WINDOW, {})
    require((w.get('target'), hex(w.get('start', 0)), hex(w.get('end', 0)), w.get('target_body_sha256')) ==
            ('node115', reassess['start_va'], reassess['end_va'], reassess['target_body_sha256']),
            f'{REASSESS_WINDOW} is not the registered window of {reassess["start_va"]}')
    check_reassess_layout(reassess, registry)
    vector_controls = check_vectors(rows)
    pending = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
    require(pending == registry_windows(doc), 'windows.json differs from records.json')
    index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
    for w in pending['windows']:
        current = registry.get(w['id'], {})
        prefix = 'research/work-items/RE-005-i3912-action-'
        chain = ['rmp-fields', 'rmp-calls', 'enum-calls', 'dispatch-calls', 'dispatch-data']
        for step, earlier in zip(chain, chain[1:]):
            if current.get('evidence') == f'{prefix}{step}/comparison.json':
                prior = current['prior_candidate']
                require(prior['evidence'] == f'{prefix}{earlier}/comparison.json' and
                        all(current[k] == prior[k] for k in
                            ('id', 'start', 'end', 'component', 'target', 'target_body_sha256')),
                        'dispatcher call placement identity')
                current = prior
        if current.get('evidence') == 'research/work-items/RE-005-i3912-action-dispatch-data/comparison.json':
            require(w['start'] == DISPATCH and all(current[k] == w[k] for k in
                    ('id', 'start', 'end', 'component', 'target', 'target_body_sha256')), 'dispatcher identity')
            # Only the PC32 fields may differ from the original compiler input.
            src = current['source']
            linked = bytes.fromhex((ROOT / src['path']).read_text())
            placed = linked[src['offset']:src['offset']+DISPATCH_END-DISPATCH]
            require(sha(placed) == src['body_sha256'], 'placed dispatcher digest')
            record = next(r for r in doc['records'] if r['start'] == DISPATCH)
            restored = bytearray(placed)
            for f in record['relocations']:
                if f['kind'] == 2:
                    off = f['offset']
                    require(placed[off:off+4] == node.read(DISPATCH+off, 4), 'placed PC32')
                    restored[off:off+4] = bytes(4)
            require(sha(restored) == record['source_body_sha256'], 'dispatcher compiler input')
            current = current['prior_candidate']
        require(current == w, f'registry entry {w["id"]} differs from windows.json')
        for rel in (w['evidence'], w['source']['path'], w['relocations']['path']):
            require(index['evidence_sha256'].get(rel) == sha((ROOT / rel).read_bytes()), f'{rel} not pinned')
    sm = summary(doc['records'])
    require(sm == doc['summary'], 'summary')
    b = sm['bindings']
    print(f'PASS: {sm["relocation_qualified_fdes"]}/{sm["fdes"]} FDEs relocation-qualified '
          f'({sm["total_bytes"]} B, {sm["equal_non_relocation_bytes"]}/{sm["non_relocation_bytes"]} non-relocation B, '
          f'{sm["total_relocations"]} relocations bound: {b.get("rodata", 0)} rodata, {b.get("call", 0)} call, '
          f'{b.get("got", 0)} GOT, {b.get("plt", 0)} PLT, {b.get("panic-location", 0)} panic Location, '
          f'{b.get("jump-table", 0)} jump table)')
    print(f'arm table re-derived from node #115: {len(rows)} arms {tables["kinds"]}; '
          f'{counts["arms"]} callee bindings; src/action-wire variants.rs agrees on {len(rows)} names')
    print(f'negative controls rejected: {counts["flips"]} non-relocation byte flips, {counts["shifts"]} '
          f'+8 relocation shifts, {counts["truncations"]} extent truncations, {counts["literals"]} literal '
          f'mutations, {counts["locations"]} Location mutation, {counts["table"]} jump-table swaps, '
          f'1 arm-table swap' + ('; all four rebuilds reproduced' if build else ''))
    registered = [spec for spec in SPECS if 'registered_as' in spec]
    for spec in registered:
        print(f'registry: {spec["start"]:#x} already registered as {spec["registered_as"]} (same extent and digest'
              + ('; its source body equals this rebuild' if spec['start'] in same_source else '') + ')')
    print(f'registry: {len(pending["windows"])} original windows retained in the registry '
          f'({sum(w["end"] - w["start"] for w in pending["windows"])} B), evidence pinned; '
          f'{reassess["start_va"]} registered as {REASSESS_WINDOW} (same extent and digest; its 201 B rebuild has '
          f'this packet\'s 198 B instructions and call offsets plus one duplicated mov [rbx], rbp tag store)')
    for name, where in placement.items():
        print(f'{name} build placement: ' + '; '.join(f'{k} {",".join(v)}' for k, v in where.items()))
    for name, prof in doc['build_profiles'].items():
        print(f'{name} build reproduces {len(hit[name])}/{len(prof)} profiled functions; not: ' + ', '.join(
            f'{p["start_va"]} ({"/".join(str(c["bytes"]) for c in p["compiled"])} B vs {p["target_bytes"]} B)'
            for p in prof if not p['matched']))
    print(f'cgu_sweep.tsv: serialize_entry {ENTRY} is reproduced only at {entry_hits} codegen units; no build at '
          f'{SWEEP_CGUS[0]}-{SWEEP_CGUS[-2]} or {SWEEP_CGUS[-1]} units reproduces it together with its caller '
          f'{ENTRY_CALLER} or either write_str callee ({", ".join(ENTRY_CALLEES)}); '
          f'{counts["profiles"]} mutated profiles and sweep rows claiming one rejected')
    print('rebuild name order: ' + '; '.join(f'{name} {o["objects"]} codegen units, {o["descending_pairs"]} of '
                                             f'{o["adjacent_pairs"]} adjacent function pairs descend'
                                             for name, o in order.items()))
    print(f'node #115 name order: {VISIT_U8:#x}..{VISIT_U8_END:#x} is serde Visitor::visit_u8 (calls '
          f'{DE_ERROR_CUSTOM:#x}); among {len(NAME_ORDER_115)} named windows from {ENTRY} to 0x41c6610 the only '
          f'descending step is ' + ', '.join(f'{a:#x} -> {b:#x}' for a, b in steps)
          + f', so a codegen-unit boundary lies among the {len(gap) + 1} gaps around the {len(gap)} FDEs '
          f'{gap[0]:#x}..{node.frames[gap[-1]]["end"]:#x}; neighbours {gap[-1]:#x} and 0x41c5490 rejected as visit_u8')
    for u, found in same_shape:
        print(f'unmatched {u["start_va"]} ({u["target_bytes"]} B): the {u["compiled_bytes"]} B rebuild equals '
              f'{len(found)} other FDE(s) outside its call fields: ' + ', '.join(
                  f'{x["start_va"]} (called from {",".join(c["site_va"] + " in " + c["fde_start"] for c in x["caller_sites"])})'
                  for x in found) + '; one flipped byte matches none')
    print(f'noop vectors: 16 preimages from the rebuilt arm-0 encoding {noop_message(rows).hex()} match '
          f'RE-005-node115-action-signing/noop.tsv connection ids and EIP-712 digests; '
          f'{vector_controls} corrupted preimages rejected')


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--build-dir', type=Path)
    ap.add_argument('--profile', nargs=2, metavar=('CGUS', 'BUILD'),
                    help='print the cgu_sweep.tsv rows of one build directory (used by cgu_sweep.sh)')
    args = ap.parse_args()
    if args.profile:
        rows = profile_rows(build_profile(Node(), build_functions(Path(args.profile[1]))), int(args.profile[0]))
        print('\n'.join('\t'.join(r[c] for c in SWEEP_COLUMNS) for r in rows))
        return
    if args.generate:
        require(args.build_dir is not None, '--generate needs --build-dir')
        generate(args.build_dir)
    verify(args.build_dir)


if __name__ == '__main__':
    main()
