"""Check every call and its LSDA class in the cached argument initializer."""
import argparse
import ctypes
import subprocess
import json
from pathlib import Path
from hashlib import sha256

import capstone as cs
import verify as v

require = v.require
FREE = 0x64df4a0


def trace(data, external, register):
    # Only follow the normal CFG here. The five indirect calls precede the
    # cleanup pads. SysV preserves r12 and r15 across calls.
    insns = v.count.decode(data)
    pending = [(0, False)]
    visited, indirect = set(), set()
    while pending:
        pc, known = pending.pop()
        if (pc, known) in visited:
            continue
        visited.add((pc, known))
        ins = insns[pc]
        if ins.mnemonic == 'call' and ins.operands[0].type == cs.x86.X86_OP_REG:
            require(ins.op_str == register and known, 'unproven release register')
            indirect.add(pc)
        if any(ins.reg_name(reg) in (register, register+'d', register+'w', register+'b')
               for reg in ins.regs_access()[1]):
            known = (ins.mnemonic == 'mov' and ins.op_str.startswith(register+', qword ptr [rip')
                     and external.get(pc) == FREE)
        if ins.group(cs.CS_GRP_JUMP):
            require(ins.operands[0].type == cs.x86.X86_OP_IMM, 'indirect branch')
            pending.append((ins.operands[0].imm, known))
        if ins.mnemonic not in ('jmp', 'ret', 'ud2'):
            pending.append((pc+ins.size, known))
    calls = {pc for pc, i in insns.items() if i.mnemonic == 'call'}
    require(len(indirect) == 5 and indirect == calls - set(external), 'indirect call coverage')
    return dict(sorted({pc: external.get(pc, FREE) for pc in calls}.items()))


def signature(sites):
    # First occurrence defines an ID for each nonzero landing, preserving
    # sharing while leaving missing entries distinct from explicit zero.
    labels = {}
    result = []
    for row in sites:
        landing = row['landing']
        if landing:
            landing = labels.setdefault(landing, len(labels)+1)
        result.append([row['dest'], landing, row['action']])
    return result


def inspect(row):
    target, source = [bytes.fromhex(row[k]) for k in ('native', 'body')]
    references = {int(k, 16)-v.INIT: addr for k, addr in row['native_references'].items()}
    fields = {r['offset']: r['dest']+r['addend']+4 for r in row['fields']}
    model = {pc: fields[pc+i.size-4] for pc, i in v.count.decode(source).items()
             if pc+i.size-4 in fields}
    require(len(model) == len(references) == 54, 'operand coverage')
    native_sites = v.sites(target, bytes.fromhex(row['native_lsda']), trace(target, references, 'r15'))
    source_sites = v.sites(source, bytes.fromhex(row['lsda']), trace(source, model, 'r12'))
    expected, actual = signature(native_sites), signature(source_sites)
    require(len(expected) == len(actual) == 35, 'call count')
    return dict(native=native_sites, source=source_sites, classes=actual,
                differences=[n for n in range(len(expected)) if expected[n] != actual[n]])


def output_delta(low, high):
    # Compare the two emitted objects without producing a shortened byte image.
    # The lower-limit object has already been placed against the target.
    def offset(pc):
        return pc if pc <= 0x249 else pc - 3

    before, after = [v.count.decode(bytes.fromhex(s['body'])) for s in (low, high)]
    require(len(before) == 165 and len(after) == 164 and
            before[0x249].bytes.hex() == '4d85ff', 'removed test')
    for seq in (before, after):
        require(seq[0x234].op_str == 'r15, rdx' and seq[0x234].mnemonic == 'mov' and
                seq[0x237].mnemonic == 'test' and seq[0x237].op_str == 'rdx, rdx' and
                seq[0x23a].mnemonic == 'jns' and seq[0x23a].operands[0].imm == 0x249,
                'flag producer')
    for pc, i in before.items():
        if pc == 0x249:
            continue
        other = after[offset(pc)]
        if i.group(cs.CS_GRP_JUMP):
            require(i.mnemonic == other.mnemonic and i.size == other.size and
                    offset(i.operands[0].imm) == other.operands[0].imm, 'branch correspondence')
        else:
            require(i.bytes == other.bytes, 'instruction difference')
    require(len(low['relocations']) == 28, 'output field count')
    for first, second in zip(low['relocations'], high['relocations'], strict=True):
        require(offset(first['offset']) == second['offset'] and
                all(first.get(k) == second.get(k) for k in ('symbol', 'kind', 'width', 'addend', 'data')),
                'output RELA mismatch')
    tables = [v.sites(bytes.fromhex(s['body']), bytes.fromhex(s['lsda']),
                      {pc: 0 for pc, i in seq.items() if i.mnemonic == 'call'})
              for s, seq in [(low, before), (high, after)]]
    require(len(tables[0]) == 23, 'output calls')
    for x, y in zip(*tables, strict=True):
        require(offset(x['pc']) == y['pc'] and x['action'] == y['action'] and
                (x['landing'] and offset(x['landing'])) == y['landing'], 'output landing')
    print('Output diagnostic: 164 common instructions, 28 RELA, 23 call sites, extra test at +0x249')


def trim_ir(folder, high):
    # Read only the two saved compiler modules containing our selected callers.
    root = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'],
                                        text=True).strip())
    llvm = ctypes.CDLL(str(root/'lib/libLLVM.so.22.1-rust-1.95.0-stable'))
    llvm.LLVMPrintModuleToString.restype = ctypes.c_void_p
    result = {}
    for crate, marker, count in [('probe', '9ARGUMENTS0', 2), ('wrapper', '11read_output(', 1)]:
        path, = folder.glob(f'probe.{crate}.*-cgu.00.*thin-lto-after-pm.bc')
        buf, module = ctypes.c_void_p(), ctypes.c_void_p()
        require(llvm.LLVMCreateMemoryBufferWithContentsOfFile(bytes(path), ctypes.byref(buf), None)
                == 0, 'read bitcode')
        require(llvm.LLVMParseBitcode2(buf, ctypes.byref(module)) == 0, 'parse bitcode')
        text = ctypes.c_void_p(llvm.LLVMPrintModuleToString(module))
        ir = ctypes.string_at(text).decode()
        llvm.LLVMDisposeMessage(text)
        llvm.LLVMDisposeModule(module)
        llvm.LLVMDisposeMemoryBuffer(buf)
        body, = [s.split('\n}')[0] for s in ir.split('\ndefine ')[1:]
                 if marker in s.split('\n', 1)[0]]
        calls = [l.strip() for l in body.splitlines() if '12trim_matches' in l]
        decl, = [l for l in ir.splitlines() if l.startswith('declare ') and '12trim_matches' in l]
        group = decl.split()[-1]
        attrs, = [l for l in ir.splitlines() if l.startswith(f'attributes {group} =')]
        require(('nounwind' in attrs) == high and len(calls) == count, 'trim attributes')
        expected = ' = call ' if high else ' = invoke '
        require(all(expected in line and decl.split('@')[1].split('(')[0] in line
                    for line in calls), 'trim operation')
        result[crate] = dict(declaration=decl, attributes=attrs, calls=calls)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=4)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 4, 'four outputs')
    image = v.count.rep.readers.Image()
    _, frames = v.count.output.pool.counter.eh_frame_records(image.data)
    selected = {}
    for addr in [v.INIT, 0x155fd80, 0x1568980, *v.HELPERS.values()]:
        f, = [f for f in frames if f['start'] < image.fdes[addr] and addr < f['end']]
        require((f['start'], f['end']) == (addr, image.fdes[addr]), 'target FDE')
        selected[addr] = f
    lo, repeat, a, b = [v.compare(d, image, selected, 'order' if i < 2 else 'imported')
                        for i, d in enumerate(args.builds)]
    require(lo == repeat, 'low repeat export')
    require(a == b, 'repeat export')
    low_ir, low_again, high_ir, high_again = [trim_ir(d, i >= 2) for i, d in enumerate(args.builds)]
    require(low_ir == low_again and high_ir == high_again, 'trim IR drift')
    print('Saved ThinLTO IR, both callers: three invokes at 177, three nounwind calls at 178')
    addr = hex(v.INIT)
    row = a['rows'][addr]
    comparison = inspect(row)
    print(a['target_sha256'])
    print('Initializer, target', len(row['native'])//2, 'object', len(row['body'])//2)
    print('Call differences', comparison['differences'])
    require(not comparison['differences'], 'call classes')
    baseline = json.loads((v.HERE/'records.json').read_bytes())['order']['rows'][addr]
    control = lo['rows'][addr]
    require(control['body'] == baseline['body'] and control['lsda'] == baseline['lsda'],
            '177 vs default order control')
    delta = inspect(control)['differences']
    require(delta == [2, 21], 'default import control')
    print('Limit 177 reproduces default order body and LSDA, differing calls', delta)
    classes = {x[1] for x in comparison['classes'] if x[1]}
    require(len(classes) == 7, 'landing count')
    print('Seven distinct nonzero landings with matching sharing and actions')
    print('Join still places at 469 bytes. Output wrapper 734 vs 737, no credit.')
    output_delta(lo['build']['output'], a['build']['output'])
    # Change one register source in each graph, leaving its load intact.
    for kind in ('native', 'body'):
        broken = dict(row)
        data = bytearray.fromhex(row[kind])
        at = next(pc for pc, i in v.count.decode(data).items()
                  if i.mnemonic == 'call' and i.op_str in ('r12', 'r15'))
        data[at+2] ^= 1
        broken[kind] = data.hex()
        try:
            inspect(broken)
        except ValueError:
            continue
        raise ValueError('unbound register accepted')
    for key in ('dest', 'action', 'landing'):
        sites = [dict(s) for s in comparison['source']]
        sites[0][key] ^= 1
        require(signature(sites) != comparison['classes'], 'class mutation')
    print('Rejected two indirect register changes, destination, action and landing split')
    # Retain both unequal bodies of interest and the full call tables.
    payload = dict(target_sha256=a['target_sha256'], initializer=row, comparison=comparison,
                   low_ir=low_ir, high_ir=high_ir,
                   low_differences=delta, low_initializer=control, output=a['build']['output'],
                   native_output=image.read(v.count.output.VA, 737, '.text').hex())
    encoded = (json.dumps(payload, indent=2)+'\n').encode()
    report = v.HERE/'unwind.json'
    if args.write:
        report.write_bytes(encoded)
    require(report.read_bytes() == encoded, 'raw exports')
    print('unwind.json', sha256(encoded).hexdigest())


if __name__ == '__main__':
    main()
