"""RE-005 #3912. Recover tagged MessagePack calls from ordered Rust field names."""
import argparse
from bisect import bisect_left
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP,
                          X86_REG_RSI, X86_REG_RDX, X86_REG_EDX, X86_REG_ECX,
                          X86_REG_R8D, X86_REG_RAX)

HERE = Path(__file__).resolve().parent
PREV = HERE.with_name('RE-005-i3912-action-rmp-calls')
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-dispatch-calls')))
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-enum-calls')))
import enum_calls
import dispatch_calls as calls
from dispatch_calls import data, need, sha

SRC = data.ROOT/'src/node115-alt-trading-action-serialize/src'


def schemas(symbols):
    """Only braced Serialize structs with plain or camelCase field names."""
    names = {sym.split('..')[-1].split('$')[0]: i for i, sym in symbols.items()}
    result = {}
    pattern = (r'#\[derive\(Serialize\)\]\s*(#\[serde\(rename_all = "camelCase"\)\]\s*)?'
               r'pub struct (\w+) \{([^}]*)\}')
    for module in ('payloads', 'user', 'deploy', 'validator', 'vote_global'):
        source = enum_calls.schema_source(module)
        for camel, name, body in re.findall(pattern, source):
            if name not in names:
                continue
            fields, types = [], []
            for raw in body.splitlines():
                line = raw.strip()
                if not line or line.startswith('//') or re.fullmatch(
                        r'#\[serde\(skip_serializing_if = "[\w:]+"\)\]', line):
                    continue
                field = re.fullmatch(r'pub (\w+): (.+),', line)
                need(field, f'unparsed {name} field {line}')
                key = field[1]
                if camel:
                    key = re.sub(r'_(\w)', lambda m: m[1].upper(), key)
                fields.append(key)
                types.append(field[2])
            i = names[name]
            need(i not in result and len(fields) == len(set(fields)), 'duplicate schema')
            result[i] = dict(name=name, keys=fields, types=types, module=module, source_sha256=sha(source.encode()))
    need(len(result) == 80, 'Rust struct inventory')
    source = (SRC/'types.rs').read_text()
    # The report hashed the entire file for the two cancel element types.
    # Reverse only the unrelated OrderWireSerde changes for that file digest.
    historical = source.replace('use crate::vote_global::{AssetWire, User};',
                                'use crate::vote_global::User;', 1)
    historical = historical.replace('struct OrderWireSerde {\n    pub a: AssetWire,',
                                    'struct OrderWireSerde {\n    pub a: u32,', 1)
    historical = historical.replace('a: AssetWire(asset),', 'a: asset,', 1)
    # Likewise the later ValidatorProfile rewrite with its two ProfileAddress callbacks.
    historical = re.sub(
        r"\n// #115 formats the profile with `format!` .*?(?=\nimpl Serialize for ValidatorProfile \{)", '',
        historical, count=1, flags=re.S)
    historical = historical.replace(
        '            "{}-{}-{}",\n'
        '            self.power,\n'
        '            ProfileAddress(&self.validator),\n'
        '            ProfileAddress(&self.signer)\n',
        '            "{}-{:?}-{:?}",\n'
        '            self.power, self.validator, self.signer\n', 1)
    historical = re.sub(r"\n/// `0x` and all 40 lowercase digits of an address, leading zeros kept\.\n"
                        r"struct ProfileAddress[^\n]*\n\nimpl std::fmt::Display for ProfileAddress.*?\n}\n", '',
                        historical, count=1, flags=re.S)
    need(sha(historical.encode()) == '75b19c9b46c9e424057aea0fe47babb5b75db7ea775744bd9868c430c0436ccd',
         'historical cancel element source')
    for decl in result.values():
        if decl['keys'] != ['cancels', 'f']:
            continue
        element, = re.findall(r'UnvalidatedCollection<Vec<(\w+)>>', decl['types'][0])
        fields, = re.findall(r'#\[derive\(Serialize\)\]\s*pub struct '+element+r' \{([^}]*)\}', source)
        need('#' not in fields and decl['name'] == element+'Action', 'cancel element')
        decl['element'] = dict(name=element, keys=re.findall(r'pub (\w+):', fields),
                               source_sha256=sha(historical.encode()))
    return result


def rodata(image, insn, length):
    region = image.named['.rodata']
    off = insn.address+insn.size+insn.disp-region['address']
    if 0 <= off <= region['size']-length:
        pos = region['offset']+off
        return bytes(image.blob[pos:pos+length])


def immediate(insn, reg):
    if insn.mnemonic == 'mov':
        dst, src = insn.operands
        if dst.type == X86_OP_REG and dst.reg == reg and src.type == X86_OP_IMM:
            return src.imm


def rip(insn, reg):
    return (insn.mnemonic == 'lea' and insn.operands[0].reg == reg
            and insn.operands[1].mem.base == X86_REG_RIP)


def payload_bytes(image, previous, src, size):
    if src.type == X86_OP_IMM:
        return src.imm.to_bytes(size, 'little', signed=src.imm < 0)
    if src.type != X86_OP_REG or not previous.operands:
        return None
    dst = previous.operands[0]
    if dst.type != X86_OP_REG or dst.reg != src.reg or dst.size != size:
        return None
    if previous.mnemonic == 'movabs' and size == 8:
        value = previous.operands[1].imm
        return value.to_bytes(size, 'little', signed=value < 0)
    if (previous.mnemonic in ('movups', 'movaps', 'movdqa', 'movdqu') and size == 16
            and previous.operands[1].type == X86_OP_MEM
            and previous.operands[1].mem.base == X86_REG_RIP):
        return rodata(image, previous, size)


def inline_key(image, ops, index):
    """After a fixstr header the cursor advances by one. Allow overlapping stores only if equal."""
    marker, length = ops[index].operands
    base, cursor = marker.mem.base, marker.mem.index
    size = length.imm-0xa0
    inc = ops[index+1] if index+1 < len(ops) else None
    if inc is None or inc.mnemonic != 'inc' or inc.operands[0].reg != cursor:
        return None
    buf, stores = {}, []
    for j in range(index+1, min(index+18, len(ops))):
        inst = ops[j]
        if inst.mnemonic in ('call', 'ret', 'jmp'):
            break
        if inst.mnemonic not in ('mov', 'movups', 'movdqu'):
            continue
        dst, src = inst.operands
        if dst.type != X86_OP_MEM or (dst.mem.base, dst.mem.index, dst.mem.scale) != (base, cursor, 1):
            continue
        piece = payload_bytes(image, ops[j-1], src, dst.size)
        if piece is None or not 0 <= dst.mem.disp <= size-len(piece):
            return None
        for k, value in enumerate(piece, dst.mem.disp):
            if buf.setdefault(k, value) != value:
                return None
        stores.append([inst.address, dst.mem.disp, piece.hex()])
        if len(buf) == size:
            raw = bytes(buf[k] for k in range(size))
            if re.fullmatch(rb'\w+', raw):
                return dict(key=raw.decode(), pc=ops[index].address, stores=stores)
            break


def callee(x):
    if x.mnemonic == 'call' and x.size == 5 and x.bytes[0] == 0xe8:
        return x.operands[0].imm


def string_arg(image, ops, index, reg, length_reg):
    """Literal pointer and constant length passed to a call, with no intervening branch."""
    pointer = length = None
    for x in reversed(ops[max(0, index-6):index]):
        if x.mnemonic.startswith(('j', 'call', 'ret')):
            break
        if pointer is None and rip(x, reg):
            pointer = x
        if length is None:
            length = immediate(x, length_reg)
        if pointer and length is not None:
            if 0 < length < 64:
                value = rodata(image, pointer, length)
                if value and re.fullmatch(rb'\w+', value):
                    return dict(key=value.decode(), pc=pointer.address, call=ops[index].address)
            break


def tag(ops, writer):
    """Recognize both dynamic tag strings loaded from the tagged serializer."""
    writes = [i for i, x in enumerate(ops) if callee(x) == writer]
    if len(writes) < 2:
        return None
    p, q = writes[:2]
    if q-p > 10 or any(x.mnemonic == 'call' for x in ops[p+1:q]):
        return None
    offsets = defaultdict(set)
    for x in ops[:p]:
        if x.mnemonic == 'mov' and x.operands[1].type == X86_OP_MEM and x.operands[1].size == 8:
            m = x.operands[1].mem
            offsets[m.base].add(m.disp)
    if not any({32, 40, 48, 56} <= v for v in offsets.values()):
        return None
    return p, q


def header(ops, writer, helper):
    first = next((i for i, x in enumerate(ops) if x.mnemonic == 'call'), None)
    if first is None:
        return None
    before = ops[:first]
    if callee(ops[first]) == helper:
        counts = [immediate(x, X86_REG_R8D) for x in before]
        count = next((v for v in reversed(counts) if v is not None), None)
        return first, dict(helper=helper, pc=ops[first].address, count=count)
    hit = tag(ops, writer)
    if not hit:
        return None
    p, q = hit
    counts = set()
    for x in before:
        if x.mnemonic in ('or', 'mov') and x.operands[1].type == X86_OP_IMM:
            dst, src = x.operands
            if dst.size == 1 and 0x81 <= src.imm <= 0x8f:
                counts.add(src.imm-0x81)
        if first < p:
            value = immediate(x, X86_REG_EDX)
            if value is not None and 1 <= value <= 15:
                counts.add(value-1)
    if counts == {0}:
        # The empty braced struct only writes the two dynamic tag strings.
        if sum(callee(x) == writer for x in ops) != 2:
            return None
        if any(x.mnemonic == 'call' for x in ops[q+1:next(
                (i for i, x in enumerate(ops) if x.mnemonic == 'ret'), len(ops))]):
            return None
    if len(counts) == 1:
        return q, dict(tag_calls=[ops[p].address, ops[q].address], count=counts.pop())


def keys(image, ops, writer, start, sub=None):
    """Direct write_str operands, inline fixstr stores and one level of field wrappers."""
    for j in range(start, len(ops)):
        x = ops[j]
        if x.mnemonic == 'mov':
            dst, src = x.operands
            if (dst.type == X86_OP_MEM and dst.mem.index and not dst.mem.disp and dst.mem.scale == 1
                    and dst.size == 1 and src.type == X86_OP_IMM and 0xa0 < src.imm < 0xc0):
                key = inline_key(image, ops, j)
                if key:
                    yield key
        addr = callee(x)
        if addr == writer:
            key = string_arg(image, ops, j, X86_REG_RSI, X86_REG_EDX)
            if key:
                yield key
        elif addr and sub and addr in image.fde_ends:
            key = string_arg(image, ops, j, X86_REG_RDX, X86_REG_ECX)
            if key and writer in calls.branches(image, addr):
                yield dict(key, helper=addr)
            elif not key:
                for k in sub(addr):
                    yield dict(k, helper=addr, via=x.address)


def nested_keys(image, ops, writer, instructions, schemas):
    """Cancel and CancelByCloid differ inside the collection, before the flag."""
    choices = {tuple(d['element']['keys']) for d in schemas.values() if 'element' in d}
    matches = []
    for i, x in enumerate(ops):
        wrapper = callee(x)
        if wrapper not in image.fde_ends:
            continue
        literal = string_arg(image, ops, i, X86_REG_RDX, X86_REG_ECX)
        if not literal or literal['key'] != 'UnvalidatedCollection':
            continue
        for item in sorted(calls.branches(image, wrapper)):
            if image.fde_ends[item]-item > 4096:
                continue
            fields = list(keys(image, instructions(item), writer, 0))
            if tuple(f['key'] for f in fields) in choices:
                matches.append(dict(wrapper=wrapper, literal=literal, item=item, fields=fields))
    return matches


def identify(schema, head, found):
    """Select a complete ordered field sequence. Never break ties by FDE order."""
    choices = {}
    for i, decl in schema.items():
        names = decl['keys']
        named = head.get('type_name')
        if named is not None and named != decl['name']:
            continue
        if head['count'] != len(names) and not (named and head['count'] is None):
            continue
        if not names and ('tag_calls' not in head or found):
            continue
        witnesses = [k for k in found if k['key'] in names]
        if [k['key'] for k in witnesses] != names:
            continue
        if 'element' in decl:
            nested = head.get('nested', [])
            if not nested or any([k['key'] for k in path['fields']] != decl['element']['keys']
                                 for path in nested):
                continue
            if not all(witnesses[0]['pc'] < path['literal']['call'] < witnesses[1]['pc']
                       for path in nested):
                continue
        choices[i] = witnesses
    if len(choices) > 1:
        layouts = {(tuple(schema[i]['keys']), tuple(schema[i]['types'])) for i in choices}
        if len(layouts) != 1:
            return {}
    return choices


def signer(image, helper, pool):
    # The MessagePack instances materialize the stack length BEFORE the LEA.
    source = (SRC/'user.rs').read_text().split('pub enum CSignerAction {', 1)[1].split('\n    }', 1)[0]
    labels = re.findall(r'#\[serde\(rename = "(\w+)"\)\]', source)
    need(labels == ['unjailSelf', 'jailSelf', 'voteJail'], 'CSigner labels')
    results = []
    for addr in sorted(pool):
        if calls.ordered_edges(image, addr).count(helper) != 1:
            continue
        insns = enum_calls.instructions(image, addr)
        witnessed = {}
        ops = list(insns.values())
        for j, x in enumerate(ops):
            if j < 2 or not rip(x, capstone.x86.X86_REG_R9):
                continue
            prev = ops[j-1]
            if rip(prev, X86_REG_RAX) and rodata(image, prev, 13) == b'CSignerAction':
                prev = ops[j-2]
            if prev.mnemonic != 'mov':
                continue
            dst, length = prev.operands
            if (dst.type != X86_OP_MEM or dst.mem.base != capstone.x86.X86_REG_RSP
                    or dst.mem.disp or dst.mem.index or length.type != X86_OP_IMM):
                continue
            for label in labels:
                if length.imm == len(label) and rodata(image, x, len(label)) == label.encode():
                    witnessed[label] = prev.address
        if set(witnessed) == set(labels):
            vote = enum_calls.trace(image, insns, witnessed['voteJail'], 'voteJail', helper)
            results.append(dict(address=addr, end=image.fde_ends[addr], helper=helper,
                                labels=witnessed, vote=vote))
    need(len(results) == 1, 'CSigner candidates')
    return results


def groups(image, inputs):
    """Recover the three sets of dispatchers from the established read-only tables."""
    section = image.named['.rodata']
    offset = section['offset']
    names = data.schema()
    _, order = data.compiler_inputs(names)
    placements, _ = data.predict(section['address'], image.blob[offset:offset+section['size']],
                                 names, inputs, order)
    return [[s for s, row in placements.items() if row['pool'] == i] for i in range(3)]


def json_names(image, families, schema):
    """A literal Rust type name, length and field count at the first serialize_struct call."""
    helpers = {s: f['anchor'] for s, f in families.items() if f['role'] == calls.STRUCT}
    inbound = calls.incoming(image, set(helpers.values()))
    types = {d['name']: i for i, d in schema.items()}
    found = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for s, helper in helpers.items():
        results = defaultdict(list)
        for a in sorted(inbound[helper]):
            n = image.exact_fde(a)[1]-a
            at = image.offset(a)
            ops = list(md.disasm(bytes(image.blob[at:at+min(n, 128)]), a))
            j = next((i for i, x in enumerate(ops) if x.mnemonic == 'call'), None)
            if j is None or callee(ops[j]) != helper:
                continue
            name = string_arg(image, ops, j, X86_REG_RDX, X86_REG_ECX)
            if not name or name['key'] not in types:
                continue
            i = types[name['key']]
            if not any(immediate(x, X86_REG_R8D) == len(schema[i]['keys']) for x in ops[:j]):
                continue
            results[i].append(dict(address=a, helper=helper, **name))
        found[s] = results
    return found


def runs(image, options):
    """Exactly one FDE per serializer in a run, no intervening FDE or non-alignment gap."""
    for row in product(*options):
        ordered = sorted(row)
        start = bisect_left(image.starts, ordered[0])
        if list(image.starts[start:start+len(row)]) != ordered:
            continue
        if all((image.fde_ends[a]+15) & ~15 == b for a, b in zip(ordered, ordered[1:])):
            yield list(row)


def resolve_pairs(image, families, schema, inputs, predicted):
    """Only split identical layouts when the entire pair has one disjoint assignment."""
    named = json_names(image, families, schema)
    audit = []
    for pool, group in enumerate(groups(image, inputs)):
        js = [s for s in group if s in named]
        mp = [s for s in group if s in predicted]
        need(len(mp) == 2 and len(js) in (1, 2) and len(group) == len(mp)+len(js), 'serializer pool')
        choices = [predicted[s]['choices'] for s in mp]
        # Hold the schema labels out of the MessagePack side of the control.
        blind = [sorted({p['address'] for i in schema for p in c.get(i, [])}) for c in choices]
        controls = dict(agree=[], ambiguous=[], missing=[])
        pairs = []
        for i, decl in schema.items():
            witnesses = [named[s].get(i, []) for s in js]
            if not all(len(w) == 1 for w in witnesses):
                continue
            anchors = [[w[0]['address']] for w in witnesses]
            options = [[p['address'] for p in c.get(i, [])] for c in choices]
            if all(len(v) == 1 for v in options):
                rows = list(runs(image, anchors+blind))
                if len(rows) == 1:
                    need(rows[0][-2:] == [v[0] for v in options], 'blind group disagreement')
                    controls['agree'].append(i)
                else:
                    controls['ambiguous' if rows else 'missing'].append(i)
            elif all(len(v) == 2 for v in options):
                rows = list(runs(image, anchors+options))
                need(len(rows) == 1, 'ambiguous serializer run')
                pairs.append(dict(index=i, name=decl['name'], json=[w[0] for w in witnesses],
                                  options=options, selected=rows[0], blind_runs=len(list(runs(image, anchors+blind)))))
        need(len(pairs) == 2, 'unpaired serializer')
        first, second = pairs
        for key in ('keys', 'types'):
            need(schema[first['index']][key] == schema[second['index']][key], 'layout disagreement')
        need(first['options'] == second['options'], 'different candidate pairs')
        need(set(first['selected']).isdisjoint(second['selected']), 'shared serializer')
        for pair in pairs:
            i = pair['index']
            for candidates, addr in zip(choices, pair['selected'][-2:], strict=True):
                chosen, = [c for c in candidates[i] if c['address'] == addr]
                candidates[i] = [dict(chosen, pool=pool)]
        audit.append(dict(pool=pool, json=js, messagepack=mp, pairs=pairs, controls=controls))
    return audit


def predict(image, compiler, schema, fill):
    inputs, sites, _, templates = compiler
    red = calls.redact(image, inputs, fill)
    matches = calls.children(red, templates, inputs)
    families = calls.families(red, sites, matches)
    structs = {v for copies in matches.values() for edges in copies.values()
               for sym, v, _ in edges if sym.endswith(calls.STRUCT)}
    writers = {s: f['anchor'] for s, f in families.items() if f['role'] == calls.WRITE}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def instructions(a):
        end = red.exact_fde(a)[1]
        pos = red.offset(a)
        return list(md.disasm(bytes(red.blob[pos:pos+end-a]), a))

    helpers = {}
    for s, w in writers.items():
        candidates = [a for a in structs if tag(instructions(a), w)]
        need(len(candidates) == 1, f'struct helper {s:#x}: {candidates}')
        helpers[s] = candidates[0]
    choices = calls.classify(red, families, matches)
    variants = {}
    for s in writers:
        variant, = {p[2] for (d, _), group in choices.items() if d == s and len(group) == 1
                    for p in group.values() if p[0] == 'via-variant'}
        variants[s] = variant
    inbound = calls.incoming(red, set(writers.values()) | set(helpers.values()) | set(variants.values()))
    signer_index, = [i for i, sym in compiler[2].items() if sym.endswith('..CSignerAction$GT$9serialize')]
    result = {}
    for s, w in writers.items():
        helper = helpers[s]
        cache = {}

        def sub(addr):
            if addr not in cache:
                cache[addr] = []
                if addr != helper and red.fde_ends[addr]-addr <= 4096:
                    body = instructions(addr)
                    # Outlined serialize_field functions test the map flag before
                    # their first key, which may itself be an inline fixstr.
                    if not tag(body, w) and any(
                            x.mnemonic == 'cmp' and x.op_str.startswith(
                                ('byte ptr [rsi + 0x1b], ', 'byte ptr [rsi + 0xb], '))
                            for x in body[:16]):
                        first = next(keys(red, body, w, 0), None)
                        if first and first['pc']-addr < 128:
                            cache[addr] = [first]
            return cache[addr]

        by_index = defaultdict(list)
        pool = inbound[w] | inbound[helper]
        tagged = 0
        for a in sorted(pool):
            if a in inputs or a == helper:
                continue
            ops = instructions(a)
            match = header(ops, w, helper)
            if not match:
                continue
            pos, head = match
            if 'helper' in head:
                name = string_arg(red, ops, pos, X86_REG_RAX, X86_REG_ECX)
                if name:
                    head.update(type_name=name['key'], name_pc=name['pc'])
            tagged += 1
            found = list(keys(red, ops, w, pos+1, sub))
            if any(f['key'] == 'cancels' for f in found):
                head['nested'] = nested_keys(red, ops, w, instructions, schema)
            selected = identify(schema, head, found)
            for index, fields in selected.items():
                by_index[index].append(dict(address=a, end=red.fde_ends[a], header=head, fields=fields))
        by_index[signer_index] = signer(red, variants[s], inbound[variants[s]])
        result[s] = dict(family=families[s], helper=helper, callers=len(pool),
                         tagged=tagged, choices=dict(by_index))
    audit = resolve_pairs(red, families, schema, inputs, result)
    return result, audit


def analyze(image):
    compiler = calls.compiler()
    inputs, sites, symbols, _ = compiler
    schema = schemas(symbols)
    result, groups_checked = predict(image, compiler, schema, 0)
    need((result, groups_checked) == predict(image, compiler, schema, 255), 'dispatcher redaction drift')

    prior = json.loads((PREV/'comparison.json').read_bytes())
    old = bytes.fromhex((PREV/'placed.hex').read_text())
    need(prior['target_sha256'] == data.SHA, 'prior identity')
    rows, archive = [], bytearray()
    lines = ['dispatcher\tindex\tfield\tstatus\tdestinations']
    for r in prior['records']:
        start, end, pos = r['start'], r['end'], r['source_offset']
        source = old[pos:pos+end-start]
        need(sha(source) == r['source_body_sha256'], 'prior digest')
        fields = r['relocations']
        need(all(f in inputs[start][1] and f['kind'] == 4 for f in fields), 'compiler field')
        pending = {f['offset'] for f in fields}
        candidates = result[start]['choices']
        arms, checks = [], []
        for i, off in sites[start].items():
            choices = candidates.get(i, [])
            if off not in pending:
                if len(choices) == 1:
                    delta = choices[0]['address']-start-off-4
                    need(source[off:off+4] == struct.pack('<i', delta), 'prior disagreement')
                    checks.append(i)
                continue
            status = 'missing'
            if len(choices) == 1:
                dest = choices[0]['address']
                peers = [j for j, group in candidates.items() if j != i and
                         any(p['address'] == dest for p in group)]
                for j in peers:
                    other = sites[start][j]
                    need(len(candidates[j]) == 1 and other not in pending, 'unverified alias')
                    need(source[other:other+4] == struct.pack('<i', dest-start-other-4), 'alias disagreement')
                choices[0]['aliases'] = peers
                status = 'new'
            elif choices:
                status = 'ambiguous'
            arms.append(dict(index=i, offset=off, candidates=choices))
            addresses = ','.join(hex(p['address']) for p in choices) or '-'
            lines.append(f'{start:#x}\t{i}\t{off}\t{status}\t{addresses}')
        body, keep, placed = calls.link(start, source, fields, arms)
        off = image.offset(start)
        target = image.blob[off:off+len(source)]
        before = data.compare(source, target, fields)
        after = data.compare(body, target, keep)
        need(before == r['after'] and sha(target) == r['target_body_sha256'], 'prior comparison')
        need(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
             f'placement mismatch at {start:#x}')
        for field, addr in placed.items():
            shifted = struct.pack('<i', addr+8-start-field-4)
            need(shifted != target[field:field+4], 'shift accepted')
        stats = {k: v for k, v in result[start].items() if k != 'choices'}
        rows.append(dict(start=start, end=end, source_offset=len(archive), source_body_sha256=sha(body),
                         prior_sha256=sha(source), target_body_sha256=sha(target), **stats,
                         confirmed=checks, arms=arms, placed=len(placed),
                         before=before, after=after, relocations=keep))
        archive.extend(body)
    report = dict(target_sha256=data.SHA, fills=[0, 255], schemas=schema, groups=groups_checked, records=rows)
    return report, bytes(archive), '\n'.join(lines)+'\n'


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    report, code, log = analyze(data.model.load_image(data.NODE, data.SHA))
    for name, text in data.render(report, code, log).items():
        if args.write:
            (HERE/name).write_text(text)
        need(text == (HERE/name).read_text(), 'drift in '+name)
    print('node115', data.SHA, 'schemas', len(report['schemas']))
    rows = report['records']
    for r in rows:
        print(hex(r['start']), r['placed'], 'new,', len(r['relocations']), 'left,',
              r['before']['raw_equal_bytes'], '->', r['after']['raw_equal_bytes'], 'raw')
    print(len(rows), 'FDEs,', len(code), 'bytes, fills 00 and FF agree,',
          sum(r['placed'] for r in rows), 'new,', sum(len(r['relocations']) for r in rows), 'remaining')
    print(sum(len(r['confirmed']) for r in rows), 'prior placements confirmed')
    print(sum(r['before']['raw_equal_bytes'] for r in rows), '->',
          sum(r['after']['raw_equal_bytes'] for r in rows), 'raw equal')
