#!/usr/bin/env python3
"""RE-001 #3925. Static, file-backed ELF VAs only. Print the ownership evidence."""
import argparse
import hashlib
import io
import json
import struct
from itertools import product
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_README_MD_EXACT = ['# RE-001 #3925 · Does 0x46dba10 belong to action-wire?', '', '**Keep `vaults` under R7, weak. The defining component remains unproved.**', 'The function touches storage for five fields, reads four complete logical values and', 'constructs all five fields of a new `CreateVaultAction`. The distinction matters twice.', "The old fee's presence is never read. The new action is element **one** of an enclosing", 'pair. R1 supplies evidence for the nested type without settling the owner of the function.', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', 'from `provenance/artifacts.json`. Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`.', 'All addresses are ELF virtual addresses. FDE `0x12bcdf0` covers', '`[0x46dba10,0x46dbb9f)`, 399 bytes, 105 instructions.', '', '## Independent layout and observed flow', '', 'The struct calls at `0x28fb38c` and `0x53c434c` pass 17 bytes from `0x5ff9c4`', 'and `0x9250d9` respectively, both reading `CreateVaultAction`. Each computes', '`5 − [tag < 1]`. Each field call pairs a literal and length in RSI/EDX with the', 'value address in RCX. [verify.py](verify.py) extracts both maps before inspecting', 'the entry. A third writer at `0x46c9450` pairs the keys with actual loads.', 'The two named writers are separate from this call chain and may share source.', '', 'At the entry, RDX is saved in RBP. All offsets below are hex. Stack offsets use', 'RSP after the prologue. The copy starts at stack +28.', '', '| Key | Named field start | Input loads in the entry | Copy on stack |', '| --- | --- | --- | --- |', '| name | +10 | +20 length at 46dba2c, +18 pointer at 46dba41 if nonempty | +38/+40/+48 length, new pointer, length |', '| description | +28 | +38 length at 46dba69, +30 pointer at 46dba72 if nonempty | +50/+58/+60 same pattern |', '| initialUsd | +40 | low eight bytes of the 16-byte load at 46dbae3 | +68 via 46dbae7 |', '| nonce | +48 | high eight bytes of that load | +70 via the same store |', '| maxUsdcFee | +00 | only +08 at 46dbaae | +28 tag zero at 46dbad5, +30 payload at 46dbade |', '', 'Both string paths bypass allocation and use pointer 1 at length zero. The static', 'trace follows register definitions, spills, allocation results and `memcpy` arguments', 'for all four empty/nonempty combinations. With both strings nonempty the entry loads', '56 of 80 inline bytes. The [standalone clone](../RE-010-i3912-action-traits-clone-debug/)', 'loads 64, including the full option at `0x5b5b596`. Both rebuild the two capacities.', 'The eight-byte difference is exactly the tag. Two inputs differing only in that word', "give identical request loads here. No meaning is assigned to an absent option's payload.", '', 'At `0x46dbac6/ce` the entry also loads 16+4 bytes from the separate RSI argument.', 'It places them at stack +10 and passes that pair base in RSI at `0x46dbaf6`.', 'Only the first 65 bytes of `0x38d2ef0` are inspected, ending with the forwarding', 'call at `0x38d2f2c`. The [pair writer](../RE-009-node115-l1-create-vault-tuple-writer/)', 'takes the base in RDX, writes a count of two, uses the base for element zero and', 'passes base +18 to `0x46c9450` at `0x41d4dbc`. Hence +10 +18 = +28 independently', 'of the request stores. The latter writer reads the tag at `0x46c9470`. Zero takes', '`0x46c95ca` past the payload load and fifth key. Copying the payload has no effect', 'on which fee gets written.', '', '## Ownership decision and prior evidence', '', '- [R1](../RE-001-node115-ownership-rules/rules.md) permits a whole-field **write**.', '  A zero tag defines a complete absent option. Counting only input bytes would miss', '  this evidence. The [type table](../RE-001-node115-function-owners/type-owners.tsv)', '  gives `CreateVaultAction` to `action-wire` on the payload basis (T4 fallback).', '  That makes action-wire a lead. R1 gives the outer type priority. The outer write', '  builds a pair with a separate 20-byte value. No component-owned enclosing type', '  is identified. Treating the pair as transient still leaves two input roles and', '  no evidence that either is the declared receiver.', '- The entry does more than a generic copy or release. R2/R2b and R3 have no', '  demonstrated library, closure or base-crate basis. The [handler review](../RE-001-i3925-vaults-handler-owners/)', '  already traced the non-state arguments and listed the six request offsets.', '  Neither a Vault nor Exchange receiver is shown (R4). All nine RIP references', '  are calls. No home source line or stronger published decision was found.', '  Place and callers remain leads (R5/R6). The specific R7 ruling therefore stands.', '- The live shard [vaults-3925-dec24.json](../../byte-windows/vaults-3925-dec24.json)', '  registers `node115-i3925-ca-46dba10` under vaults. The [inventory](../RE-001-node115-vaults-binary-inventory/weak.tsv)', '  still marks it weak. Earlier [layout observations](../RE-005-node115-vault-address-derivation/)', '  and the [entry rebuild](../RE-001-i3925-vaults-create-address-entry/) remain separate,', '  including the plain-description negative (102/105 instructions). This check adds', '  the independent named-field comparison, full-clone contrast and outer-type test.', '  No build, operand placement, masks, match credit or gate change.', '', '## Replay and limits', '', 'Offline on Darwin arm64 with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel detail)', 'and pyelftools 0.33. From the repository root after integration, or set R and W', 'to the absolute checkout and isolated packet paths respectively for a split replay.', '', '```sh', 'R="$PWD"', 'W="$R/research/work-items/RE-001-node115-vault-create-dec27"', 'python3 -B "$W/verify.py" --root "$R" | cmp - "$W/offline.log"', '(cd "$W" && shasum -a 256 -c MANIFEST.sha256)', '```', '', 'The integrated verifier also defaults to its fourth parent. [offline.log](offline.log)', 'records six rejected alternatives on decoded operands or maps. The seventh is an', 'actual [Vault layout](../RE-001-i3925-vaults-clone-receivers/) from `0x28ba160`.', 'Its two string starts are +20/+38. Shifting by 10 aligns both but maps the first', 'scalar to `user_states` at +50, named through `0x293aa20`.', '', 'Analysis covers successful copies with the usual SysV preserved registers and', 'allocator/copy contracts. Error and unwind behavior, exact wrapper declarations', "and the opaque callee's internals are outside scope. No captured code runs.", 'A source location belonging to this body or independent evidence of a declared', 'method receiver could resolve the remaining ownership question.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
    raise AssertionError('README.md exact mismatch')


HERE = Path(__file__).resolve()
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = 'artifacts/node/115/hl-node'
ENTRY, COPY = 0x46dba10, 0x5b5b4f0
NAMED = (0x28fb360, 0x53c4320)
FORWARD, PAIR, DIRECT = 0x38d2ef0, 0x41d4c70, 0x46c9450
KEYS = ('name', 'description', 'initialUsd', 'nonce', 'maxUsdcFee')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def image(root):
    raw = (root / NODE).read_bytes()
    prov = json.loads((root / 'provenance/artifacts.json').read_bytes())['files']
    item, = [p for p in prov if p['path'] == NODE]
    check(len(raw) == item['size'] and hashlib.sha256(raw).hexdigest() == item['sha256'] == SHA, 'node identity')
    elf = ELFFile(io.BytesIO(raw))
    check(elf.elfclass == 64 and elf.little_endian and elf['e_machine'] == 'EM_X86_64', 'machine')
    print('RE-001 #3925 Linux x86-64 node #115', NODE, SHA)
    print('ELF VA, ends exclusive. Replay: python3 -B "$W/verify.py" --root "$R"')
    return elf


def data(va, n):
    for s in loads:
        off = va - s['p_vaddr']
        if 0 <= off and off + n <= s['p_filesz']:
            elf.stream.seek(s['p_offset'] + off)
            return elf.stream.read(n)
    raise ValueError(f'unbacked {va:#x}')


def decode(va, prefix=None):
    # Validate the indexed FDE itself, including the two CIE forms used here.
    f = fdes[va]
    size, back, delta, length = struct.unpack('<IIiI', data(f, 16))
    cie = data(f + 4 - back, 25)
    check(cie[4:9] == b'\0\0\0\0\1' and (cie[9:17] == b'zR\0\1x\x10\1\x1b' or
          (cie[9:19] == b'zPLR\0\1x\x10\7\x9b' and cie[23:25] == b'\x1b\x1b')), 'CIE pcrel/sdata4')
    check(size >= 12 and f + 8 + delta == va and 0 < (prefix or length) <= length, 'FDE')
    n = prefix or length
    ins = list(md.disasm(data(va, n), va))
    check(sum(i.size for i in ins) == n, 'incomplete decode')
    print(f'FDE {f:#x} {va:#x}..{va+length:#x} decoded {n}/{length} B {len(ins)} insns')
    return ins


def ops(seq, k, *want):
    got = [i.mnemonic + ' ' + i.op_str for i in seq[k:k+len(want)]]
    check(got == list(want), f'unexpected sequence at {seq[k].address:#x}: {got}')


def disp(i, reg, dst, op='mov'):
    a, b = i.operands
    check(i.mnemonic == op and i.reg_name(a.reg) == dst and b.type == cs.CS_OP_MEM
          and i.reg_name(b.mem.base) == reg and not b.mem.index and b.size == 8, 'field addressing')
    return b.mem.disp


def literal(i, j, ptr='rsi', count='edx'):
    address = i.address + i.size + disp(i, 'rip', ptr, 'lea')
    a, b = j.operands
    check(j.mnemonic == 'mov' and j.reg_name(a.reg) == count and b.type == cs.CS_OP_IMM, 'literal size')
    return data(address, b.imm).decode('ascii')


def schema(s):
    """Extract the struct and five (key, &value) pairs from the successful writer path."""
    h, *calls = [j for j, i in enumerate(s) if i.mnemonic == 'call'][:6]
    ops(s, h-8, 'mov rbx, rdi', 'mov r14, qword ptr [rdi]', 'cmp r14, 1', 'mov r8d, 5', 'sbb r8, 0')
    typ = literal(s[h-3], s[h-1], 'rdx', 'ecx')
    fields = {}
    for j in calls[:-1]:
        key = literal(s[j-3], s[j-1])
        fields[key] = disp(s[j-4], 'rbx', 'rcx', 'lea')
    j = calls[-1]
    ops(s, j-8, 'test r14, r14', f'je {s[j+3].address:#x}')
    ops(s, j-1, 'mov rcx, rbx')
    fields[literal(s[j-4], s[j-2])] = 0
    check(typ == 'CreateVaultAction' and tuple(fields) == KEYS, 'struct/keys')
    print(f'{s[h].address:#x} {typ} 5-[tag<1]', ' '.join(
        f'{s[k].address:#x}:{name}+{off:#x}' for k, (name, off) in zip(calls, fields.items())))
    return fields


def projection(s, fields):
    """Independent map path. Bind each literal to the loads feeding its value call."""
    ops(s, 6, 'mov r14, rdx', 'mov r15, rsi')
    ops(s, 10, 'mov r13, qword ptr [rsi]', 'cmp r13, 1', 'mov edx, 5', 'sbb edx, 0')
    calls = [j for j, i in enumerate(s) if i.mnemonic == 'call']
    check(len(calls) == 11, 'direct writer calls')
    lines = []
    for key_index, (k, v) in enumerate(zip(calls[2:10:2], calls[3:10:2])):
        ops(s, k-5, 'cmp byte ptr [r14 + 0xb], 1')
        name = literal(s[k-3], s[k-2])
        check(name == KEYS[key_index], 'key order')
        off = fields[name]
        ops(s, k, 'call 0x41c6110')
        if name in KEYS[:2]:
            slots = [disp(s[v-3], 'r15', 'rsi'), disp(s[v-2], 'r15', 'rdx')]
            check(slots == [off+8, off+16], 'string pointer/length')
            ops(s, v, 'call 0x41c6110')
        else:
            slots = [disp(s[v-3], 'r15', 'rdx')]
            check(slots == [off], 'scalar slot')
            ops(s, v, 'call 0x3d517e0')
        lines.append(f'{s[k].address:#x} {name} -> {s[v].address:#x} ' + ' '.join(map(hex, slots)))
    j = calls[-1]
    ops(s, j-8, 'test r13, r13', f'je {s[j+4].address:#x}')
    key = literal(s[j-5], s[j-3], 'rdx', 'ecx')
    check(key == KEYS[-1] and fields[key] == 0 and disp(s[j-6], 'r15', 'r9') == 8, 'fee slot')
    print(*lines, sep='\n')
    print(f'{s[10].address:#x} tag +0, {s[j-7].address:#x} zero skips {s[j-6].address:#x} +8 -> {s[j].address:#x} {key}')


def handoff():
    # Stop at the first call. Only its ABI forwarding is in scope.
    f = decode(FORWARD, 0x41)
    ops(f, 5, 'mov rdx, rsi')
    ops(f, 12, f'call {PAIR:#x}')
    p = decode(PAIR)
    ops(p, 7, 'mov r15, rdx')
    ops(p, 11, 'mov dword ptr [rsp + 0x70], 0x1000400')
    ops(p, 14, 'lea r12, [rsp + 0x68]')
    ops(p, 24, 'mov qword ptr [rsp + 0x40], r12')
    ops(p, 34, 'mov r13, qword ptr [rsp + 0x40]')
    ops(p, 16, 'mov edx, 2', 'call 0x3d50270')
    ops(p, 28, 'mov rdx, r15', 'call 0x41d3a50')
    ops(p, 73, 'mov rsi, r15', 'mov rdx, r13', f'call {DIRECT:#x}')
    check([i.mnemonic for i in p[7:76] if 'r15' in i.op_str] == ['mov','mov','add','mov']
          and p[71].op_str.startswith('r15, '), 'pair base')
    shift = p[71].operands[1].imm
    print(f'{f[-1].address:#x} rsi->rdx pair, {p[29].address:#x} element 0, {p[75].address:#x} element 1 rsi=pair+{shift:#x}')
    return shift


def flow(s, clone, empty):
    """Static reaching definitions along a normal path. No data or code execution."""
    regs = {'rsp': 'frame', 'rdi': 'out', 'rsi': 'req' if clone else 'user', 'rdx': 'req'}
    stores, reads, copies = {}, {}, []
    start, end = (7, 48) if clone else (7, 55)
    skip = 0
    for j in range(start, end):
        i = s[j]
        if i.address < skip:
            continue
        if i.mnemonic == 'test':
            reg = i.reg_name(i.operands[0].reg)
            check(i.op_str == f'{reg}, {reg}' and s[j+1].mnemonic == 'je', 'zero guard')
            if reg != 'rax' and regs[reg] in empty:
                skip = s[j+1].operands[0].imm
            continue
        if i.mnemonic == 'je':
            continue  # exclude allocation failure
        if i.mnemonic == 'call':
            slot = i.address + i.size + i.operands[0].mem.disp
            if slot == 0x64df480:
                result = ('new', regs['rdi'])
            else:
                check(slot == 0x64df508, 'unexpected call')
                copies.append(tuple(regs[r] for r in ('rdi', 'rsi', 'rdx')))
                result = regs['rdi']
            for r in ('rax','rcx','rdx','rsi','rdi','xmm0'):
                regs.pop(r, None)
            regs['rax'] = result
            continue
        check(i.mnemonic in ('mov', 'movups', 'movaps'), 'unsupported definition')
        a, b = i.operands
        if b.type == cs.CS_OP_MEM:
            root, d = regs[i.reg_name(b.mem.base)], b.mem.disp
            check(not b.mem.index, 'indexed load')
            if root == 'frame':
                val = stores[root, d]
            else:
                check(root in ('req', 'user'), 'load base')
                reads[i.address] = (root, d, b.size)
                val = (root, d)
        elif b.type == cs.CS_OP_REG:
            val = regs[i.reg_name(b.reg)]
        else:
            val = b.imm
        if a.type == cs.CS_OP_MEM:
            root = regs[i.reg_name(a.mem.base)]
            check(root in ('frame', 'out') and not a.mem.index, 'store base')
            d = a.mem.disp
            check(a.size in (4, 8, 16) and (a.size != 4 or val == ('user',16)), 'store width')
            stores[root, d] = val
            if a.size == 16:
                stores[root, d+8] = (val[0], val[1]+8)
        else:
            dst = i.reg_name(a.reg)
            regs[{'r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15'}.get(dst, dst)] = val
    return stores, reads, copies


def verify_fields(s, fields, shift, clone=False):
    fee, first, last = (fields[x] for x in ('maxUsdcFee', 'initialUsd', 'nonce'))
    strings = [fields[x] for x in KEYS[:2]]
    if clone:
        base, root = 0, 'out'
    else:
        ops(s, 55, 'lea rdi, [rsp + 0x78]')
        ops(s, 57, f'call {FORWARD:#x}')
        pair = disp(s[56], 'rsp', 'rsi', 'lea')
        base, root = pair + shift, 'frame'
        check(all('rbp' not in i.op_str or i.mnemonic == 'pop' for i in s[58:]), 'later request use')
    for flags in product((False, True), repeat=2):
        empty = {('req', d+16) for d, flag in zip(strings, flags) if flag}
        stores, reads, copies = flow(s, clone, empty)
        expected = {fee: ('req',fee) if clone else 0, fee+8: ('req',fee+8),
                    first: ('req',first), last: ('req',last)}
        need = [(first,16), (fee,16) if clone else (fee+8,8)]
        transfers = []
        for d in strings:
            length = ('req', d+16)
            ptr = 1 if length in empty else ('new', length)
            expected.update({d:length, d+8:ptr, d+16:length})
            need.append((d+16,8))
            if length not in empty:
                transfers.append((ptr, ('req',d+8), length))
                need.append((d+8,8))
        if not clone:
            check([(d,n) for r,d,n in reads.values() if r == 'user'] == [(0,16),(16,4)], 'creator extent')
            check([stores.get((root,pair+d)) for d in (0,8,16)] == [('user',d) for d in (0,8,16)], 'creator')
        check(sorted((d,n) for r,d,n in reads.values() if r == 'req') == sorted(need), 'request loads')
        check(transfers == copies, 'string origins')
        check(len(expected) == 10 and all(stores.get((root,base+d)) == v for d,v in expected.items()), 'record definitions')
        if not any(flags):
            print('clone' if clone else 'entry', 'nonempty reads VA:base+offset/bytes',
                  *(f'{a:#x}:{r}+{d:#x}/{n}' for a,(r,d,n) in reads.items()))
            coverage = {x for r,d,n in reads.values() if r == 'req' for x in range(d, d+n)}
            missing = sorted(set(range(fee, fee+16)) - coverage)
            check(missing == ([] if clone else list(range(8))), 'fee coverage')
            print(f'  {len(coverage)}/80 input record bytes, omitted fee bytes {missing}')
    print(f'  {root}+{base:#x} all 10 words, tag={expected[fee]}, 4 string path combinations')


def baseline(root):
    research = root / 'research'
    idx = json.loads((research / 'byte-windows.json').read_bytes())
    path = 'research/byte-windows/vaults-3925-dec24.json'
    raw = (root / path).read_bytes()
    check(path in idx['shards'] and hashlib.sha256(raw).hexdigest() == idx['evidence_sha256'][path], 'shard')
    w, = [w for w in json.loads(raw)['windows'] if w['start'] == ENTRY]
    digest = hashlib.sha256(data(ENTRY, 399)).hexdigest()
    check(w['target'] == 'node115' and w['end'] == ENTRY+399 and w['target_body_sha256'] == digest, 'window')
    print('registry', w['id'], w['component'], digest)
    folder = research / 'work-items'
    types = folder / 'RE-001-node115-function-owners/type-owners.tsv'
    row, = [l.split('\t') for l in types.read_text().splitlines() if l.startswith('CreateVaultAction\t')]
    check(row[1:3] == ['component:action-wire','payload'], 'type table')
    rules = (folder / 'RE-001-node115-ownership-rules/rules.md').read_text()
    ruling, = [l for l in rules.splitlines() if l.startswith('| `0x46dba10`')]
    check('R7' in ruling and w['component'] == 'vaults', 'review current ruling')
    print('type table', *row[:3], '| specific ruling R7 weak')


def vault_control(fields):
    # Real confounder: two adjacent owned strings with exactly the same spacing.
    v, w = decode(0x28ba160), decode(0x293aa20)
    ops(v, 8, 'mov rbx, rdi')
    a, b, m = [k for k,i in enumerate(v) if i.mnemonic == 'call' and
               i.op_str in ('0x25a0750', '0x293aa20')]
    alt = {literal(v[j-3], v[j-1]):disp(v[j-4], 'rbx', 'rcx', 'lea') for j in (a,b)}
    ops(w, 2, 'mov rcx, rsi')
    alt[literal(w[3], w[4])] = disp(v[m-2], 'rbx', 'rsi', 'lea')
    check(alt == {'name':32, 'description':56, 'user_states':80}, 'Vault control')
    diff = {alt[k] - fields[k] for k in KEYS[:2]}
    check(diff == {16} and alt['user_states']-16 == fields['initialUsd'], 'shifted layout')
    print('reject Vault: name +0x20 description +0x38. Rebase by 0x10 collides with user_states +0x50')


def controls(s, fields, shift, direct):
    # Change one decoded operand at a time, never the image or a digest.
    for va, k, arg, new, why in [
        (0x46dbaae, 1, 'disp', 0, 'load tag instead of payload'),
        (0x46dbad5, 1, 'imm', 1, 'retain present fee'),
        (0x46dba72, 1, 'disp', fields['name']+8, 'description uses name pointer'),
        (0x46dbae7, 0, 'disp', 0x60, 'misplaced scalar pair')]:
        i, = [i for i in s if i.address == va]
        obj = i.operands[k].mem if arg == 'disp' else i.operands[k].value
        old = getattr(obj, arg)
        setattr(obj, arg, new)
        try:
            verify_fields(s, fields, shift)
        except ValueError as e:
            print(f'reject {va:#x} {why}: {e}')
        else:
            raise ValueError('accepted ' + why)
        finally:
            setattr(obj, arg, old)
    swapped = dict(fields, initialUsd=fields['nonce'], nonce=fields['initialUsd'])
    for test, why in [(lambda: projection(direct, swapped), 'swapped scalar keys'),
                      (lambda: verify_fields(s, fields, shift-8), 'pair element one word early')]:
        try:
            test()
        except ValueError as e:
            print(f'reject {why}: {e}')
        else:
            raise ValueError('accepted ' + why)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parents[3])
    root = parser.parse_args().root.resolve()
    elf = image(root)
    loads = list(elf.iter_segments('PT_LOAD'))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    h, b = hdr.data(), hdr['sh_addr']
    check(h[:4] == b'\1\x1b\3\x3b' and 12+8*int.from_bytes(h[8:12],'little') == len(h), 'FDE table')
    fdes = {b+x:b+y for x,y in struct.iter_unpack('<ii', h[12:])}
    baseline(root)
    rel = {a:(info, val) for a,info,val in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())}
    info, _ = rel[0x64df508]
    check(info & 0xffffffff == 6 and elf.get_section_by_name('.dynsym').get_symbol(info>>32).name == 'memcpy'
          and rel[0x64df480] == (8,0x6355830), 'copy edges')
    print('slots 0x64df480 -> 0x6355830, 0x64df508 -> memcpy')
    fields, second = [schema(decode(a)) for a in NAMED]
    check(fields == second, 'writer disagreement')
    direct = decode(DIRECT)
    projection(direct, fields)
    shift = handoff()
    verify_fields(decode(COPY), fields, shift, True)
    entry = decode(ENTRY)
    check(len(entry) == 105 and entry[-1].address+entry[-1].size == ENTRY+399, 'entry bounds')
    refs = [i for i in entry if 'rip' in i.op_str]
    check(len(refs) == 9 and all(i.mnemonic == 'call' for i in refs), 'entry data reference')
    print('entry: 9 RIP-relative references, all indirect calls. No direct literal or Location via RIP.')
    verify_fields(entry, fields, shift)
    vault_control(fields)
    controls(entry, fields, shift, direct)
    print('PASS: input fee tag unread, payload copied, new tag zero. Complete nested write. R7 weak keep.')
