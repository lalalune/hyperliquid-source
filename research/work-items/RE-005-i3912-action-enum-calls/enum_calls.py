"""RE-005 #3912. Tagged enum children of the eleven node #115 Action dispatchers."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
PRIOR = HERE.with_name('RE-005-i3912-action-dispatch-calls')
sys.path.insert(0, str(PRIOR))
import dispatch_calls as calls
from dispatch_calls import data, need, sha

SRC = data.ROOT/'src/node115-alt-trading-action-serialize/src'
MODULES = {20: 'vote_global', 21: 'vote_global', 27: 'deploy', 68: 'deploy', 79: 'user'}


def schema_source(module):
    """Replay the source revision of the enum and MessagePack field reports."""
    source = (SRC/(module+'.rs')).read_text()
    if module == 'deploy':
        # 0f0dcad246 wrapped the RegisterToken2 payload. Recover the original
        # module for the old file digest without modifying the live crate.
        need(sha(source.encode()) == '28e268fbdc270b88fa49e00a055c978a1d910548e8266d65c488666b0de2f68c',
             'current deploy module')
        source = source.replace('spec: Unvalidated<TokenSpec>,', 'spec: TokenSpec,', 1)
        need(sha(source.encode()) == 'dba0b3ca78eef0aff819c275aeb36cea54dfd76b8b06e35f2d09846a5784f367',
             'historical deploy module')
    return source


def schema(symbols):
    """Read the five Rust enum definitions, keeping variant order and serde names."""
    result = {}
    for index, module in MODULES.items():
        name = symbols[index].split('..')[-1].split('$')[0]
        source = schema_source(module)
        head, = re.finditer(r'^( *)pub enum '+re.escape(name)+r' \{\n', source, re.M)
        pad = head[1]
        body = source[head.end():].split('\n'+pad+'}', 1)[0]
        ident = pad+'    '
        items = re.findall('^'+ident+r'(?:#\[serde\(rename = "(\w+)"\)\]\n'+ident+
                           r')?(\w+)( *\{|\(|,)', body, re.M)
        need(len(items) == len(re.findall('^'+ident+r'\w', body, re.M)), 'unparsed variant')
        names = {}
        camel = 'rename_all = "camelCase"' in source[:head.start()].splitlines()[-1]
        for slot, (rename, key, kind) in enumerate(items):
            if kind.endswith('{'):
                wire = rename or (key[0].lower()+key[1:] if camel else key)
                names[slot] = wire
        need(names and len(set(names.values())) == len(names), 'variant names')
        result[index] = dict(name=name, module=module, size=len(items), variants=names,
                             source_sha256=sha(source.encode()))
    need(len({len(v['variants']) for v in result.values()}) == len(result), 'ambiguous call counts')
    return result


def instructions(image, start):
    size = image.exact_fde(start)[1]-start
    pos = image.offset(start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    raw = bytes(image.blob[pos:pos+size])
    return {i.address: i for i in md.disasm(raw, start)}


def lea(insn):
    if insn.mnemonic == 'lea' and insn.operands[1].mem.base == capstone.x86.X86_REG_RIP:
        return insn.address+insn.size+insn.disp
    return None


def table_entries(image, addr, count, insns):
    cells = [addr+n for n in struct.unpack_from(f'<{count}i', image.blob, image.offset(addr))]
    return cells if all(pc in insns for pc in cells) else None


def jump_table(image, insns, count):
    ro = image.named['.rodata']
    options = []
    for x in insns.values():
        addr = lea(x)
        if addr is None or addr % 4 or not ro['address'] <= addr <= ro['address']+ro['size']-count*4:
            continue
        cells = table_entries(image, addr, count, insns)
        if cells:
            options.append((addr, cells))
    need(len(options) == 1, 'missing or ambiguous table')
    return options[0]


def trace(image, insns, pc, key, helper):
    """Follow a struct variant's straight-line setup and direct jumps to its first call."""
    start = pc
    visited = set()
    address = size = None
    ro = image.named['.rodata']
    while pc in insns and pc not in visited:
        visited.add(pc)
        x = insns[pc]
        pc += x.size
        ops = x.operands
        if x.mnemonic == 'lea' and ops[0].reg == capstone.x86.X86_REG_R9:
            address = lea(x)
        if x.mnemonic == 'push' and ops[0].type == capstone.x86.X86_OP_IMM:
            size = ops[0].imm
        if (x.mnemonic == 'mov' and ops[0].type == capstone.x86.X86_OP_MEM and
                ops[0].mem.base == capstone.x86.X86_REG_RSP and ops[0].mem.disp == 0 and
                ops[0].mem.index == 0 and ops[1].type == capstone.x86.X86_OP_IMM):
            size = ops[1].imm
        if x.mnemonic == 'jmp' and ops[0].type == capstone.x86.X86_OP_IMM:
            pc = ops[0].imm
        elif x.mnemonic == 'call':
            need(x.bytes[0] == 0xe8 and ops[0].imm == helper, 'wrong variant helper')
            need(size == len(key) and address is not None, 'variant pointer or length')
            need(ro['address'] <= address <= ro['address']+ro['size']-size, 'key location')
            pos = image.offset(address)
            need(image.blob[pos:pos+size] == key.encode(), 'variant literal')
            return dict(entry=start, name=key, address=address, length=size,
                        call=x.address, instructions=len(visited))
        elif x.mnemonic.startswith('j') or x.mnemonic == 'ret':
            break
    raise ValueError('unresolved arm control flow')


def handlers(image, predictions, schemas):
    families = {}
    for start, arms in predictions.items():
        helpers = {proof['callee'] for arm in arms for proof in arm['candidates']
                   if len(arm['candidates']) == 1 and proof['kind'] == 'via-variant'}
        need(len(helpers) == 1, 'variant helper identity')
        families[start] = helpers.pop()
    need(len(set(families.values())) == len(families), 'shared variant helper')
    refs = calls.incoming(image, set(families.values()))
    result = {}
    for start, helper in families.items():
        parents = sorted(refs[helper])
        need(not set(parents) & predictions.keys(), 'held parent')
        counts = {p: calls.ordered_edges(image, p).count(helper) for p in parents}
        found = {}
        for index, model in schemas.items():
            keys = model['variants']
            eligible = [p for p in parents if counts[p] == len(keys)]
            matches = []
            for candidate in eligible:
                insns = instructions(image, candidate)
                try:
                    table, cells = jump_table(image, insns, model['size'])
                    witnesses = [dict(slot=slot, **trace(image, insns, cells[slot], key, helper))
                                 for slot, key in keys.items()]
                except ValueError:
                    continue
                if len({w['call'] for w in witnesses}) != len(keys):
                    continue
                matches.append(dict(index=index, kind='enum', address=candidate, end=image.exact_fde(candidate)[1],
                                    helper=helper, table=table, cells=cells, witnesses=witnesses,
                                    eligible=eligible))
            need(len(matches) == 1, f'enum {index}, dispatcher {start:#x}: {len(matches)} matches')
            found[index] = matches[0]
        result[start] = found
    return result


def struct_name(image, start, helper):
    """Read the name pointer and length passed to the first tagged struct call."""
    address = size = None
    ro = image.named['.rodata']
    for x in instructions(image, start).values():
        args = x.operands
        if x.mnemonic == 'lea' and args[0].reg == capstone.x86.X86_REG_RDX:
            address = lea(x)
        if (x.mnemonic == 'mov' and args[0].type == capstone.x86.X86_OP_REG and
                args[0].reg == capstone.x86.X86_REG_ECX and args[1].type == capstone.x86.X86_OP_IMM):
            size = args[1].imm
        if x.mnemonic == 'call':
            if (address is not None and size and x.bytes[0] == 0xe8 and args[0].imm == helper and
                    ro['address'] <= address <= ro['address']+ro['size']-size):
                pos = image.offset(address)
                raw = image.blob[pos:pos+size]
                if re.fullmatch(rb'[A-Za-z_]\w*', raw):
                    return dict(address=start, kind='named', key=address, length=size, name=raw.decode(),
                                helper=helper, call=x.address)
            return None
    return None


def unit_shape(image, start, helper):
    """One map entry between literal braces, with two calls to the same growth helper."""
    edges = calls.ordered_edges(image, start)
    if len(edges) != 3 or edges[0] != helper or edges[1] == helper or edges[1] != edges[2]:
        return None
    braces, loads = [], []
    entry = None
    for x in instructions(image, start).values():
        args = x.operands
        if x.mnemonic == 'mov':
            if (args[0].type == capstone.x86.X86_OP_MEM and args[0].size == 1 and
                    args[1].type == capstone.x86.X86_OP_IMM and args[1].imm in (123, 125)):
                braces.append((x.address, args[1].imm))
            if (entry is None and args[1].type == capstone.x86.X86_OP_MEM and
                    args[1].size == 8 and args[1].mem.base == capstone.x86.X86_REG_RDI):
                loads.append(args[1].mem.disp)
        if x.mnemonic == 'call' and entry is None:
            if x.bytes[0] != 0xe8 or args[0].imm != helper:
                return None
            entry = x.address
    if (sorted(loads) == [32, 40, 48, 56, 64] and [v for _, v in braces] == [123, 125] and
            entry is not None and braces[0][0] < entry < braces[1][0]):
        return dict(address=start, kind='unit', loads=loads, braces=braces, helper=helper,
                    call=entry, growth=edges[1])
    return None


def signer(image, helper, refs):
    """CSigner selects its three arms with comparisons."""
    source = (SRC/'user.rs').read_text().split('pub enum CSignerAction {', 1)[1].split('\n    }', 1)[0]
    keys = re.findall(r'#\[serde\(rename = "(\w+)"\)\]', source)
    need(keys == ['unjailSelf', 'jailSelf', 'voteJail'], 'CSigner schema')
    result = []
    for addr in sorted(refs):
        if calls.ordered_edges(image, addr).count(helper) != 1:
            continue
        insns = instructions(image, addr)
        literals = {}
        for x in insns.values():
            pointer = lea(x)
            if pointer is None or x.operands[0].reg not in (capstone.x86.X86_REG_R8, capstone.x86.X86_REG_R9):
                continue
            pos = image.offset(pointer)
            for key in keys:
                if image.blob[pos:pos+len(key)] == key.encode():
                    literals[key] = x.address
        if literals.keys() == set(keys):
            proof = trace(image, insns, literals[keys[2]], keys[2], helper)
            result.append(dict(address=addr, kind='signer', helper=helper, literals=literals, witness=proof))
    need(len(result) == 1, 'signer ambiguity')
    return result[0]


def json_arms(image, compiler, families, earlier, result):
    _, sites, symbols, _ = compiler
    tagged = {s: f['anchor'] for s, f in families.items() if f['role'] == calls.STRUCT}
    entry = {s: calls.ordered_edges(image, helper)[0] for s, helper in tagged.items()}
    variants = {s: result[s][20]['helper'] for s in tagged}
    refs = calls.incoming(image, set(tagged.values()) | set(entry.values()) | set(variants.values()))
    for s, helper in tagged.items():
        named = {}
        for addr in sorted(refs[helper]):
            proof = struct_name(image, addr, helper)
            if proof:
                named.setdefault(proof['name'], []).append(proof)
        units = [p for addr in sorted(refs[entry[s]]) if (p := unit_shape(image, addr, entry[s]))]
        for arm in earlier[s]:
            i = arm['index']
            symbol = symbols[i]
            if symbol.endswith('21serialize_unit_struct'):
                choices = units
            elif symbol.endswith('..CSignerAction$GT$9serialize'):
                choices = [signer(image, variants[s], refs[variants[s]])]
            else:
                choices = named.get(symbol.split('..')[-1].split('$')[0], [])
            if len(choices) == 1:
                if len(arm['candidates']) == 1:
                    need(arm['candidates'][0]['address'] == choices[0]['address'], 'earlier call conflict')
                else:
                    need(i not in result[s], 'two proofs')
                    result[s][i] = choices[0]
        missing = set(sites[s]) - set(result[s]) - {a['index'] for a in earlier[s] if len(a['candidates']) == 1}
        need(not missing, f'unresolved JSON arms {s:#x} {missing}')


def predict(image, fill, compiler, schemas):
    inputs = compiler[0]
    red = calls.redact(image, inputs, fill)
    _, families, earlier = calls.predict(red, *compiler)
    result = handlers(red, earlier, schemas)
    json_arms(red, compiler, families, earlier, result)
    return result


def analyze(image):
    compiler = calls.compiler()
    inputs, sites, symbols, _ = compiler
    schemas = schema(symbols)
    found = predict(image, 0, compiler, schemas)
    need(found == predict(image, 255, compiler, schemas), 'redaction disagreement')
    # Finish every prediction before consulting any prior link or dispatcher text.
    prior = json.loads((PRIOR/'comparison.json').read_bytes())
    old = bytes.fromhex((PRIOR/'placed.hex').read_text())
    need(prior['target_sha256'] == data.SHA, 'previous target')
    archive, records = bytearray(), []
    lines = ['dispatcher\tindex\tfield\tsymbol\tbasis\tdestination\tjump_table\tslots\tstruct_calls\thelper']
    for row in prior['records']:
        start, end, pos = row['start'], row['end'], row['source_offset']
        source = old[pos:pos+end-start]
        need(sha(source) == row['source_body_sha256'], 'prior source digest')
        off = image.offset(start)
        target = image.blob[off:off+len(source)]
        need(sha(target) == row['target_body_sha256'], 'target digest')
        fields = row['relocations']
        need(all(f in inputs[start][1] for f in fields), 'unrecognized field')
        before = data.compare(source, target, fields)
        need(before == row['after'], 'prior comparison')
        arms = []
        live = {f['offset'] for f in fields}
        for index, field in sites[start].items():
            if field not in live:
                continue
            proof = found[start].get(index)
            arms.append(dict(index=index, offset=field, candidates=[proof] if proof else []))
            if proof:
                name = symbols[index].split('..')[-1]
                table = hex(proof['table']) if index in schemas else '-'
                count = len(proof.get('cells', []))
                checks = len(proof.get('witnesses', []))
                lines.append(f"{start:#x}\t{index}\t{field}\t{name}\t{proof['kind']}\t{proof['address']:#x}\t"
                             f"{table}\t{count}\t{checks}\t{proof['helper']:#x}")
        code, keep, placed = calls.link(start, source, fields, arms)
        need(len(placed) == len(found[start]) >= len(schemas), 'enum coverage')
        after = data.compare(code, target, keep)
        need(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
             'wrong destination')
        for field, address in placed.items():
            shifted = struct.pack('<i', address+8-(start+field+4))
            need(shifted != target[field:field+4], 'accepted shift')
        records.append(dict(start=start, end=end, source_offset=len(archive),
                            source_body_sha256=sha(code), prior_sha256=sha(source),
                            target_body_sha256=sha(target), before=before, after=after,
                            arms=arms, placed=len(placed), shifted_rejected=len(placed), relocations=keep))
        archive.extend(code)
    report = dict(target_sha256=data.SHA, redactions=[0, 255], schemas=schemas, records=records)
    return report, bytes(archive), '\n'.join(lines)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, blob, text = analyze(data.model.load_image(data.NODE, data.SHA))
    for filename, contents in data.render(report, blob, text).items():
        if args.write:
            (HERE/filename).write_text(contents)
        need((HERE/filename).read_text() == contents, 'drift in '+filename)
    print('node115', data.SHA)
    rows = report['records']
    for row in rows:
        print(hex(row['start']), row['placed'], 'placed,', row['before']['raw_equal_bytes'],
              '->', row['after']['raw_equal_bytes'], 'raw,', len(row['relocations']), 'remaining')
    proofs = [p for r in rows for a in r['arms'] for p in a['candidates']]
    print(len(rows), 'FDEs,', len(blob), 'bytes, fills 00 and FF agree,', len(proofs), 'PLT32')
    print(sum(len(p.get('cells', ())) for p in proofs), 'table entries,',
          sum(len(p.get('witnesses', ())) for p in proofs), 'struct variants,',
          sum(r['shifted_rejected'] for r in rows), 'shifts rejected')
    print(sum(r['before']['raw_equal_bytes'] for r in rows), '->',
          sum(r['after']['raw_equal_bytes'] for r in rows), 'raw equal,',
          sum(len(r['relocations']) for r in rows), 'remaining PLT32')
