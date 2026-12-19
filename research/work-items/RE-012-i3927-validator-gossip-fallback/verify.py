#!/usr/bin/env python3
"""RE-012 #3927: which gossip-config load each node #115 run mode uses, and how it fails.

Re-derives every claim of README.md from the pinned ELF:

* the two code-pointer slots of the gossip-config loaders and every
  instruction that reads them;
* the mode-byte partition of both startup futures (0x2af0660, 0x2cbbbe0):
  the fallible loader 0x5644fd0 is reached only on the mode-2
  (run-non-validator) arm and the load-or-default wrapper 0x5644c40 only on
  the other arm (mode 1, run-validator), including every await resume of the
  states each arm stores;
* the wrapper's error arm (warning, default tracker request, no error return);
* the default value 0x57d2200 builds and its second-load report;
* the loader's failure classes: tag 0x40 (no regular file, chains 0 and 3),
  tag 0x41 (decode failure, after an ERROR line), and two panics (chain
  mismatch, empty roots).

Static only: the target is read as bytes and decoded with Capstone. It is never
executed or emulated.

    python3 research/work-items/RE-012-i3927-validator-gossip-fallback/verify.py
    python3 .../verify.py --write   # regenerate records.json (deterministic)
"""
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402  repository .eh_frame parser

TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RECORDS = HERE / 'records.json'
HELPER = ROOT / 'research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/verify.py'
HELPER_SHA256 = 'dbb2898ae0766867a0219dd3756cae4ad3ef77d9e407f8582a74c87930ed1887'

if hashlib.sha256(HELPER.read_bytes()).hexdigest() != HELPER_SHA256:
    print(f'FAIL: helper {HELPER.relative_to(ROOT)} changed; re-pin HELPER_SHA256 after review')
    sys.exit(1)
_spec = importlib.util.spec_from_file_location('mode2_route_helpers', HELPER)
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)
Fail, need, Elf, decode, reach, successors, exact = H.Fail, H.need, H.Elf, H.decode, H.reach, H.successors, H.exact

SLOT_OR_DEFAULT = 0x64e7480   # -> 0x5644c40, node/src/gossip_config.rs:113 load-or-default
SLOT_LOADER = 0x64e74d0       # -> 0x5644fd0, fallible loader (roots Option, chain)
OR_DEFAULT, LOADER, TRACKER = 0x5644c40, 0x5644fd0, 0x57d2200
NV_CHILD = 0x2af45f0          # mode-2 child future of 0x2af0660
JOIN, JOIN_CALL = 0x2b41b70, 0x2b42429  # startup state machine; its join-path call of 0x2af45f0

# Startup futures: outer state table, state-0 mode test, the two arm entries,
# the state-byte store, the fallible-loader site reached on the mode-2 arm and
# the load-or-default call site.
FUTURES = {
    0x2af0660: dict(table=0x6042a8, mode_cmp=(0x2af06d9, '80fa02'), mode2=0x2af06e2, other=0x2af07eb,
                    store=0x2af2438, loader_site=0x2af072f, or_default_site=0x2af1310, join_site=0x2af0a5f),
    0x2cbbbe0: dict(table=0x60bc10, mode_cmp=(0x2cbbc5e, '80f902'), mode2=0x2cbbc67, other=0x2cbbdfb,
                    store=0x2cbdb10, loader_site=0x2cbbda8, or_default_site=0x2cbc9e5, join_site=0x2cbc06b),
}


def insn_at(elf, va):
    return next(H.MD.disasm(elf.read(va, 16), va))


def asm(elf, va, text):
    i = insn_at(elf, va)
    need(f'{i.mnemonic} {i.op_str}' == text, f'{va:#x}: {i.mnemonic} {i.op_str!r} is not {text!r}')


def rip_lea(elf, va, target, what):
    i = insn_at(elf, va)
    need(i.mnemonic == 'lea' and 'rip' in i.op_str and va + i.size + i.operands[1].mem.disp == target,
         f'{va:#x} is not lea of {target:#x} ({what})')


def slot_call(elf, va, slot, what):
    i = insn_at(elf, va)
    need(i.mnemonic == 'call' and 'rip' in i.op_str and va + i.size + i.operands[0].mem.disp == slot,
         f'{va:#x} is not call [{slot:#x}] ({what})')


def text_slot_reads(elf, slot):
    """Every `call/jmp [rip+d]` or `mov r64,[rip+d]` in .text whose operand is `slot`."""
    sec = elf.secs['.text']
    base, off, size = sec[3], sec[4], sec[5]
    code = elf.data[off:off + size]
    hits = []
    for forms, length in (((b'\xff\x15', b'\xff\x25'), 6),):
        for form in forms:
            pos = code.find(form)
            while pos != -1:
                disp = struct.unpack_from('<i', code, pos + 2)[0]
                if base + pos + length + disp == slot:
                    hits.append(base + pos)
                pos = code.find(form, pos + 1)
    for pos in range(size - 7):
        b0, b1, b2 = code[pos], code[pos + 1], code[pos + 2]
        if b0 in (0x48, 0x4c) and b1 == 0x8b and (b2 & 0xc7) == 0x05:
            disp = struct.unpack_from('<i', code, pos + 3)[0]
            if base + pos + 7 + disp == slot:
                hits.append(base + pos)
    return sorted(hits)


def direct_calls_to(elf, target):
    sec = elf.secs['.text']
    base, off, size = sec[3], sec[4], sec[5]
    code = elf.data[off:off + size]
    out, pos = [], code.find(b'\xe8')
    while pos != -1 and pos + 5 <= size:
        if base + pos + 5 + struct.unpack_from('<i', code, pos + 1)[0] == target:
            out.append(base + pos)
        pos = code.find(b'\xe8', pos + 1)
    return out


def containing(extents_sorted, va):
    best = None
    for s, e in extents_sorted:
        if s <= va < e:
            best = (s, e)
    return best


def table_entries(elf, base, lo, hi, insns, limit=16):
    """Jump-table entries while each lands on an instruction of the FDE (over-approximation)."""
    out = []
    for i in range(limit):
        t = base + struct.unpack('<i', elf.read(base + 4 * i, 4))[0]
        if not (lo <= t < hi and t in insns):
            break
        out.append(t)
    return out


def indirect_table(insns, block_end):
    """The `lea rcx,[rip+T]` feeding the indirect `jmp rax` that ends a resume block."""
    a = block_end
    for _ in range(6):
        prev = max(x for x in insns if x < a)
        i = insns[prev]
        if i.mnemonic == 'lea' and i.op_str.startswith('rcx, [rip'):
            return prev + i.size + i.operands[1].mem.disp
        a = prev
    raise Fail(f'no jump-table lea before {block_end:#x}')


def stored_states(insns, arm, store):
    """Immediate values reaching the state-byte store on `arm` (mov al, imm before each edge)."""
    addrs = sorted(insns)
    prev = {addrs[i + 1]: addrs[i] for i in range(len(addrs) - 1)}
    values = {}
    for p in sorted(a for a in arm if store in successors(insns[a])[0]):
        q = prev[p] if insns[p].mnemonic == 'jmp' else p
        i = insns[q]
        need(i.mnemonic == 'mov' and i.op_str.startswith('al, '), f'state value before {p:#x} is not an immediate: {i.mnemonic} {i.op_str}')
        values[f'{q:#x}'] = int(i.op_str.split(', ')[1], 0)
    return values


def resume_closure(elf, insns, lo, hi, table, states):
    """Instructions reachable from the outer entries of `states`, following every
    jump table met on the way to a fixpoint (each table read while its entries land
    on instructions of the FDE, an over-approximation)."""
    outer = elf.table(table, 5)
    # Every jump-table base of the FDE; a table never runs into the next base.
    bases = sorted({table} | {indirect_table(insns, a) for a, i in insns.items()
                              if i.mnemonic == 'jmp' and i.operands[0].type != H.x86.X86_OP_IMM})
    seen, tables, todo = set(), {}, [outer[k] for k in sorted(set(states))]
    while todo:
        r, ind, _ = reach(insns, lo, hi, todo)
        seen |= r
        todo = []
        for a in sorted(ind):
            base = indirect_table(insns, a)
            if f'{base:#x}' in tables:
                continue
            later = [x for x in bases if x > base]
            limit = min(16, (later[0] - base) // 4) if later else 16
            ent = table_entries(elf, base, lo, hi, insns, limit)
            need(ent, f'empty jump table {base:#x}')
            tables[f'{base:#x}'] = len(ent)
            todo += [t for t in ent if t not in seen]
    return seen, tables


def derive(data, extents, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest mismatch')
    elf = Elf(data)
    ext_sorted = sorted(extents.items())
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': DIGEST}}

    # 1. Slots and their readers.
    need(elf.slot(SLOT_OR_DEFAULT) == ('relative', OR_DEFAULT), 'slot 0x64e7480 addend')
    need(elf.slot(SLOT_LOADER) == ('relative', LOADER), 'slot 0x64e74d0 addend')
    for fn in (OR_DEFAULT, LOADER):
        holders = sorted(k for k, v in elf.relative.items() if v == fn)
        need(holders == [SLOT_OR_DEFAULT if fn == OR_DEFAULT else SLOT_LOADER], f'RELATIVE holders of {fn:#x}: {holders}')
    readers = {}
    for slot, expect in ((SLOT_OR_DEFAULT, [0x2af1310, 0x2cbc9e5]), (SLOT_LOADER, [0x2af46b4, 0x2cbbda8, 0x5644c70])):
        hits = text_slot_reads(elf, slot)
        need(hits == expect, f'readers of {slot:#x}: {[hex(h) for h in hits]}')
        rows = []
        for h in hits:
            s, e = containing(ext_sorted, h)
            ins = decode(elf, s, e)
            need(h in ins and ins[h].mnemonic == 'call', f'{h:#x} is not a call instruction of FDE {s:#x}')
            rows.append({'site': f'{h:#x}', 'fde': f'{s:#x}..{e:#x}'})
        readers[f'{slot:#x}'] = rows
    rec['slots'] = {'0x64e7480': '0x5644c40 (load-or-default, gossip_config.rs:113:93)',
                    '0x64e74d0': '0x5644fd0 (fallible loader)', 'readers': readers}
    callers = direct_calls_to(elf, NV_CHILD)
    need(callers == [0x2af072f, JOIN_CALL], f'direct callers of 0x2af45f0: {[hex(c) for c in callers]}')
    need(containing(ext_sorted, JOIN_CALL) == (JOIN, 0x2b43283), 'second caller lies in 0x2b41b70')
    need(direct_calls_to(elf, JOIN) == [0x2af0a5f, 0x2cbc06b], 'callers of 0x2b41b70')
    need(not [k for k, v in elf.relative.items() if v == NV_CHILD], '0x2af45f0 is address-taken')
    need(extents.get(NV_CHILD) == 0x2af652a, 'FDE of 0x2af45f0')

    # 2. Mode partition of both startup futures.
    futures = {}
    for lo, f in FUTURES.items():
        hi = extents.get(lo)
        need(hi is not None, f'no FDE at {lo:#x}')
        insns = decode(elf, lo, hi)
        exact(elf, f['mode_cmp'][0], f['mode_cmp'][1], 'cmp mode byte, 2')
        jne = insns[f['mode_cmp'][0] + 3]
        need(jne.mnemonic == 'jne' and jne.operands[0].imm == f['other'] and jne.address + jne.size == f['mode2'],
             f'mode branch at {jne.address:#x}')
        outer = elf.table(f['table'], 5)
        need(f['mode_cmp'][0] in reach(insns, lo, hi, [outer[0]])[0], 'mode test reached from state 0')
        arms = {}
        for name in ('mode2', 'other'):
            arm, ind, ext = reach(insns, lo, hi, [f[name]])
            need(not ind and not ext, f'{name} arm of {lo:#x} has indirect or external edges')
            states = stored_states(insns, arm, f['store'])
            need(0 not in states.values(), f'{name} arm stores state 0')
            closure, inner = resume_closure(elf, insns, lo, hi, f['table'], states.values())
            arms[name] = dict(arm=arm, closure=arm | closure, states=states, inner=inner)
        m2, ot = arms['mode2'], arms['other']
        ls, ds = f['loader_site'], f['or_default_site']
        need(ls in m2['arm'] and ds not in m2['closure'], f'{lo:#x} mode-2 arm: loader site / load-or-default site')
        need(ds in ot['arm'] and ls not in ot['closure'], f'{lo:#x} other arm: load-or-default site / loader site')
        js = f['join_site']
        need(js in ot['arm'] and js not in m2['closure'], f'{lo:#x}: 0x2b41b70 call on the validator arm only')
        need(insns[js].mnemonic == 'call' and insns[js].operands[0].imm == JOIN, f'call 0x2b41b70 at {js:#x}')
        if ls == 0x2af072f:
            need(insns[ls].mnemonic == 'call' and insns[ls].operands[0].imm == NV_CHILD, 'mode-2 call of 0x2af45f0')
        futures[f'{lo:#x}'] = {
            'fde': f'{lo:#x}..{hi:#x}', 'outer_table': f"{f['table']:#x}: " + ' '.join(f'{x:#x}' for x in outer),
            'mode_test': f"{f['mode_cmp'][0]:#x} cmp mode,2; jne {f['other']:#x}",
            'mode2_arm': {'entry': f"{f['mode2']:#x}", 'instructions': len(m2['arm']), 'states_stored': m2['states'],
                          'resume_inner_tables': m2['inner'], 'with_resumes': len(m2['closure']),
                          'reaches': f'{ls:#x}' + (' (call 0x2af45f0, whose FDE holds 0x2af46b4)' if ls == 0x2af072f else ''),
                          'never_reaches': f'{ds:#x}'},
            'other_arm': {'entry': f"{f['other']:#x}", 'instructions': len(ot['arm']), 'states_stored': ot['states'],
                          'resume_inner_tables': ot['inner'], 'with_resumes': len(ot['closure']),
                          'reaches': f'{ds:#x}; {js:#x} call 0x2b41b70 (join path, see README)', 'never_reaches': f'{ls:#x}'},
        }
    # Roots absent on both mode-2 arms: i64::MIN in the child's +0x28 word.
    for va, text in [(0x2af06f3, 'movabs rsi, 0x8000000000000000'), (0x2af06fd, 'mov qword ptr [rbx + 0x28], rsi'),
                     (0x2cbbc79, 'lea r14, [rbx + 0x28]'), (0x2cbbc7d, 'movabs rcx, 0x8000000000000000'),
                     (0x2cbbc87, 'mov qword ptr [rbx + 0x28], rcx'), (0x2cbbd30, 'movdqu xmm0, xmmword ptr [r14]'),
                     (0x2cbbd35, 'movdqu xmmword ptr [rbx + 0x50], xmm0'), (0x2cbbd6e, 'lea rax, [rbx + 0x50]'),
                     (0x2cbbd8b, 'movdqu xmm0, xmmword ptr [rax]'), (0x2cbbd8f, 'movdqa xmmword ptr [rsp + 0x2170], xmm0'),
                     (0x2cbbda0, 'lea rdx, [rsp + 0x2170]')]:
        asm(elf, va, text)
    # The or-default result is stored without a test (0x2cbc9eb mov [rbx+0x4e8], rax).
    exact(elf, 0x2cbc9de, '0fb6bb56050000', 'movzx edi, byte [rbx+0x556] (chain argument)')
    exact(elf, 0x2cbc9eb, '488983e8040000', 'mov [rbx+0x4e8], rax (no error test)')
    rec['startup_futures'] = futures
    rec['nv_child_callers'] = {'0x2af072f': 'mode-2 arm of 0x2af0660, child +0x28 = None (roots absent)',
                               f'{JOIN_CALL:#x}': 'join path of 0x2b41b70 (called at 0x2af0a5f and 0x2cbc06b); '
                               'roots supplied by the status round (RE-012-node115-gossip-join-roots), not re-derived here'}

    # 3. The load-or-default wrapper 0x5644c40.
    need(extents.get(OR_DEFAULT) == 0x5644fc7, 'FDE of 0x5644c40')
    ins = decode(elf, OR_DEFAULT, 0x5644fc7)
    exact(elf, 0x5644c4c, '49be0000000000000080', 'roots = None niche')
    slot_call(elf, 0x5644c70, SLOT_LOADER, 'loader')
    exact(elf, 0x5644c76, '80bc245001000044', 'cmp tag, 0x44 (Ok)')
    rip_lea(elf, 0x5644d7f, 0x44f836, 'warning pieces')
    need(elf.read(0x44f836, 30) == b'\x1dusing default gossip config: ', 'warning text')
    rip_lea(elf, 0x5644de4, 0x43460d, 'WARN template')
    slot_call(elf, 0x5644df3, 0x64e0ae8, 'print')
    rip_lea(elf, 0x5644e5a, 0x64aaef8, 'Location 113:93')
    need(b' WARN >>> ' in elf.read(0x43460d, 24), 'WARN template')
    need(elf.slot(0x64e6e88) == ('relative', 0x564ad60), 'NodeError Display slot')
    need(elf.read(0x92a85b, 27) == b'override_gossip_config.json', 'override filename')
    exact(elf, 0x5644e55, 'c644242800', 'create flag = false')
    need(elf.location(0x64aaef8) == 'node/src/gossip_config.rs:113:93', 'Location 113:93')
    call = ins[0x5644e73]
    need(call.mnemonic == 'call' and call.operands[0].imm == TRACKER, 'direct call 0x57d2200')
    body, ind, _ = reach(ins, OR_DEFAULT, 0x5644fc7, [OR_DEFAULT])
    need(not ind, 'indirect jump in 0x5644c40')
    rets = sorted(a for a in body if ins[a].mnemonic == 'ret')
    need(rets == [0x5644c92, 0x5644eea], f'returns {rets}')
    rec['or_default'] = {
        'fde': '0x5644c40..0x5644fc7', 'returns': [f'{r:#x}' for r in rets],
        'ok': '0x5644c76 tag 0x44 -> 0x5644c92 returns the loaded pointer',
        'err': '0x5644c93: WARN "using default gossip config: {NodeError}" (template 0x43460d, Display 0x564ad60), '
               'then 0x57d2200({"override_gossip_config.json", create=false}, &chain, gossip_config.rs:113:93), '
               'Arc allocation, drop of the error, return 0x5644eea',
        'no_error_return': 'both returns yield a pointer; the other exits are handle_alloc_error and unwinding',
    }

    # 4. The default tracker value 0x57d2200 builds.
    need(extents.get(TRACKER) == 0x57d25d4, 'FDE of 0x57d2200')
    exact(elf, 0x57d221d, '440fb66e18', 'create flag [rsi+0x18]')
    slot_call(elf, 0x57d2232, 0x64e0950, 'is_file')
    need(elf.slot(0x64e0950) == ('relative', 0x1500d20), 'is_file slot')
    # No regular file: default fields in the stack image, then copied out.
    for va, hx, what in [
            (0x57d2274, '48c744244000000000', 'roots cap 0'), (0x57d227d, '48c744244801000000', 'roots ptr dangling 1'),
            (0x57d2286, '0f57c0', 'xorps'), (0x57d2289, '0f11442450', 'roots len 0, reserved root None'),
            (0x57d228e, 'c644247001', 'try_new_peers true'), (0x57d2293, '88442472', 'chain'),
            (0x57d2297, '48c744246800000000', 'reserved len 0'), (0x57d22a0, '48c744243000000000', 'n_gossip_peers None'),
            (0x57d22a9, 'c644247100', 'split_client_blocks false'),
            (0x57d2347, '48c78380000000' + '1a40f600', 'epoch stamp 0xf6401a'),
            (0x57d235c, '48b80000000000001440', 'interval 5.0'),
            (0x57d2371, '48c7437800000000', 'no load error')]:
        exact(elf, va, hx, what)
    # Regular file whose load fails: report then the same default with the error kept.
    exact(elf, 0x57d2392, 'e8' + struct.pack('<i', 0x57d25e0 - 0x57d2397).hex(), 'load 0x57d25e0')
    exact(elf, 0x57d2397, '83bc248800000002', 'Err tag 2')
    rip_lea(elf, 0x57d23e0, 0x43dc01, 'report pieces')
    rip_lea(elf, 0x57d2415, 0x64b0c00, 'report Location')
    slot_call(elf, 0x57d2424, 0x64e0b18, 'log sink')
    need(elf.read(0x43dc01, 50) == b'1could not load file, using default value. Error: ', 'report text')
    need(elf.location(0x64b0c00) == 'base/src/file_mod_time_tracker.rs:119:17', 'report Location')
    need(elf.slot(0x64e0b18) == ('relative', 0x150b310), 'log sink slot')
    for va, hx, what in [
            (0x57d2469, '48c70300000000', 'n_gossip_peers None'), (0x57d2470, '48c7431000000000', 'roots cap 0'),
            (0x57d2478, '48c7431801000000', 'roots ptr 1'), (0x57d2480, '48c7433800000000', 'reserved len 0'),
            (0x57d248b, '0f114320', 'roots len 0, reserved root None'), (0x57d248f, '66c743400100', 'try_new_peers 1, split 0'),
            (0x57d2495, '884342', 'chain'), (0x57d2498, '48894b78', 'load error kept at +0x78')]:
        exact(elf, va, hx, what)
    trk = decode(elf, TRACKER, 0x57d25d4)
    lea_targets = {a + i.size + i.operands[1].mem.disp for a, i in trk.items()
                   if i.mnemonic == 'lea' and 'rip' in i.op_str}
    need(0x92a75d not in lea_targets and 0x64aaf40 not in lea_targets, 'root assertion inside 0x57d2200')
    rec['default_tracker'] = {
        'fde': '0x57d2200..0x57d25d4',
        'value_offsets': {'+0x0 n_gossip_peers': 'None', '+0x10 root_node_ips': 'empty (cap 0, ptr 1, len 0)',
                          '+0x28 reserved_peer_ips': 'empty (root None, len 0)', '+0x40 try_new_peers': 'true',
                          '+0x41 split_client_blocks': 'false', '+0x42 chain': 'argument'},
        'tracker': {'+0x60 interval': '5.0 s', '+0x80 stamp': '0xf6401a (1970-01-01)', '+0x78 last error': 'None, or the failed load'},
        'regular_file_load_failure': '"could not load file, using default value. Error: {}" to log sink 0x150b310, '
                                     'base/src/file_mod_time_tracker.rs:119:17',
        'root_assertion': 'absent (no reference to 0x92a75d or gossip_config.rs:87:13)',
    }

    # 5. Failure classes of the fallible loader 0x5644fd0.
    need(extents.get(LOADER) == 0x5645ffb, 'FDE of 0x5644fd0')
    chains = elf.table(0x9287b4, 4)
    need(chains[0] == chains[3] == 0x56454a8, f'chain table {chains}')
    exact(elf, 0x56454d1, '41c60740', 'tag 0x40 (missing config file)')
    exact(elf, 0x56453db, '41c60741', 'tag 0x41 (invalid config file)')
    rip_lea(elf, 0x56451ec, 0x43f557, 'failed to load ...')
    need(elf.read(0x43f557, 38) == b'%failed to load gossip config file at ', 'ERROR text')
    rip_lea(elf, 0x564524b, 0x43aaa0, 'ERROR template')
    slot_call(elf, 0x564525a, 0x64e0ae8, 'print')
    need(b' ERROR >>> ' in elf.read(0x43aaa0, 24), 'ERROR template')
    exact(elf, 0x5645c56, '403aac2472010000', 'cmp chain, loaded chain')
    slot_call(elf, 0x5645d74, 0x64e74c8, 'assert_failed')
    rip_lea(elf, 0x5645d64, 0x64aaf28, 'chain assertion Location')
    need(elf.slot(0x64e74c8) == ('relative', 0x5a5d3b7), 'assert_failed slot')
    need(elf.location(0x64aaf28) == 'node/src/gossip_config.rs:86:13', 'chain assertion Location')
    rip_lea(elf, 0x5645dce, 0x92a75d, 'root assertion text')
    rip_lea(elf, 0x5645dd5, 0x64aaf40, 'root assertion Location')
    slot_call(elf, 0x5645de1, 0x64df730, 'panic')
    need(elf.read(0x92a75d, 54) == b'assertion failed: !res.read().root_node_ips.is_empty()', 'root assertion text')
    need(elf.location(0x64aaf40) == 'node/src/gossip_config.rs:87:13', 'root assertion Location')
    rec['loader_failures'] = {
        'missing': 'chain byte 0 or 3 (table 0x9287b4) and no regular file -> tag 0x40 at 0x56454d1',
        'decode': 'tracker load 0x57d25e0 Err -> ERROR "failed to load gossip config file at {path}: {err}" '
                  '(template 0x43aaa0) -> tag 0x41 at 0x56453db',
        'chain_mismatch': '0x5645c56 -> assert_failed 0x5a5d3b7 (slot 0x64e74c8), gossip_config.rs:86:13 (panic)',
        'empty_roots': '0x5645dce "assertion failed: !res.read().root_node_ips.is_empty()", gossip_config.rs:87:13 (panic)',
    }
    return rec


CONTROLS = [
    ('mode test compares with 3', 0x2cbbc60, b'\x03'),
    ('mode-2 success jumps into the validator arm', 0x2cbbdf6, b'\xe9' + struct.pack('<i', 0x2cbbdfb - 0x2cbbdfb)),
    ('mode-2 pending state becomes 3', 0x2cbc4d8, b'\x03'),
    ('validator arm stores state 4', 0x2af2437, b'\x04'),
    ('extra reader of slot 0x64e7480', 0x2af06e2, b'\xff\x15' + struct.pack('<i', 0x64e7480 - 0x2af06e8)),
    ('0x2af45f0 called from the validator arm', 0x2af0a5f, b'\xe8' + struct.pack('<i', 0x2af45f0 - 0x2af0a64)),
    ('wrapper passes create = true', 0x5644e59, b'\x01'),
    ('default try_new_peers false', 0x57d2292, b'\x00'),
    ('default roots capacity 1', 0x57d2279, b'\x01'),
    ('loader Location line 113 -> 114', 0x64aaf08, struct.pack('<I', 114)),
    ('chain table entry 3 -> Testnet arm', 0x9287c0, struct.pack('<i', 0x5645b41 - 0x9287b4)),
    ('missing tag 0x40 -> 0x41', 0x56454d4, b'\x41'),
]


def mutated(image, va, patch):
    elf = Elf(image)
    data = bytearray(image)
    off = elf.off(va, len(patch))
    data[off:off + len(patch)] = patch
    return bytes(data)


def main():
    image = TARGET.read_bytes()
    need(hashlib.sha256(image).hexdigest() == DIGEST, 'target digest mismatch')
    _, fdes, _ = fde_extents(image)
    extents = {}
    for fde in fdes:
        extents.setdefault(fde['start'], fde['end'])
    rec = derive(image, extents)
    controls = []
    for name, va, patch in CONTROLS:
        try:
            derive(mutated(image, va, patch), extents, authenticate=False)
            outcome = 'ACCEPTED'
        except Fail as exc:
            outcome = f'rejected: {exc}'
        except Exception as exc:  # a corrupted image may break decoding itself
            outcome = f'rejected: {type(exc).__name__}: {exc}'
        controls.append({'control': name, 'outcome': outcome})
        need(outcome != 'ACCEPTED', f'corruption control accepted: {name}')
    rec['corruption_controls'] = controls
    text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv:
        RECORDS.write_text(text)
    else:
        need(RECORDS.read_text() == text, 'records.json differs from the re-derived records')
    f = rec['startup_futures']
    print(f"OK: authenticated {DIGEST[:16]}...; slot readers 2+3; "
          + '; '.join(f"{k}: mode-2 arm {v['mode2_arm']['with_resumes']} insns, validator arm {v['other_arm']['with_resumes']} insns"
                      for k, v in f.items())
          + f"; wrapper has no error return; default roots empty; {len(controls)}/{len(controls)} corruption controls rejected")


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
