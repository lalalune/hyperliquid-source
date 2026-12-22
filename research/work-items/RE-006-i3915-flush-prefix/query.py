"""RE-006 #3915. Compare caller-side Rust query conventions in the spot journals."""
from replay import (ROOT, HERE, HERE2, NODE, sources, subprocess, tempfile, Path, io,
                    ELFFile, check, decode, compare, digest, json, eh_frame_records,
                    sites, route, reject, struct)


def build(indirect, venue="spot", trial=None, drops=False):
    code = sources(venue=="spot").split('// MIT. Relative')[0]
    code += (HERE2/'prefix.rs').read_text().split('/// # Safety')[0]
    source = (HERE2/'query.rs').read_text()
    if trial:
        source = (source[source.index('#[repr(C)]\npub struct Enriched'):source.index('macro_rules! project')]
                  + (HERE2/'project.rs').read_text() + source[source.index('// MIT. Unlinked'):])
        if venue == 'perp':
            source = (source.replace('Small(Small)', 'Small([u64; 9])')
                      .replace('meta: &Metadata|', 'side: u8|').replace('let side = meta.3;', '')
                      .replace('ManuallyDrop::into_inner(ManuallyDrop::new(project!(e, enrich)))',
                               'project!(e, enrich)'))
    code += source
    host = (HERE/'paths.rs').read_text()
    host = (host[:host.index('fn buffer()')] +
            (HERE2/'fixtures.rs').read_text().split('#[test]')[0] +
            host[host.index('unsafe fn duplicate'):])
    host = host.replace('Metadata(31, [1; 36])', 'Metadata(31, 1, 1, 1, [1; 33], 0)')
    host = host.replace('flush(&mut list,', 'flush(std::mem::take(&mut list),')
    if not indirect:
        host = host.replace('-> [u64; 2] {', '-> (u64, u64) {').replace('[i, 98]', '(i, 98)')
    cmd = ['rustc', '+1.95.0', '--edition=2024', '--cfg', venue, '--cfg', 'optional']
    if trial and trial != 'final_word':
        host = host.replace('Metadata(31, 1, 1, 1, [1; 33], 0)', 'Metadata(31, 1, 1, 1, [1; 33])')
    if trial in ('final_word', 'split_ready'):
        cmd += ['--cfg', trial]
    if indirect:
        cmd += ['--cfg', 'indirect']
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        d = Path(tmp)
        (d/'batch.rs').write_text(code)
        (d/'test.rs').write_text(code+host)
        subprocess.run(cmd+['--test', 'test.rs', '-o', 'tests'], cwd=d, check=True)
        check((b'2 passed; 0 failed' if trial else b'1 passed; 0 failed') in subprocess.check_output(
            ['./tests', '--test-threads=1'], cwd=d), 'host test')
        subprocess.run(cmd+['-Copt-level=3', '-Coverflow-checks=yes', '-Crelocation-model=pie',
                            '--crate-type=rlib', '--emit=obj', '-Ccodegen-units=1', 'batch.rs'],
                       cwd=d, check=True)
        obj = ELFFile(io.BytesIO((d/'batch.o').read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        result = {}
        keys=['high','low']
        if drops:
            from replay import frame
            keys.extend(s.name for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC'
                        and 'batch..Inline$GT$17h' in s.name)
        for key in keys:
            sym, = syms.get_symbol_by_name(key)
            sec = obj.get_section(sym['st_shndx'])
            check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size
                  and sym['st_info']['type'] == 'STT_FUNC', key)
            rel = []
            for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                t = syms.get_symbol(r['r_info_sym'])
                label = t.name or obj.get_section(t['st_shndx']).name
                rel.append([r['r_offset'],r['r_info_type'],r['r_addend'],label])
            if key not in ['low','high']:
                ty=key.split('batch..')[-1].split('$GT$')[0]
                check(ty not in result, 'multiple drops')
                result[ty]=sec.data(),rel,None
                result[ty+'_frame']=frame(obj,sec,syms)
                continue
            tab = obj.get_section_by_name('.gcc_except_table.'+key).data()
            result[key] = sec.data(), rel, tab
            if trial:
                section = obj.get_section_by_name('.rodata.'+key)
                links = []
                for r in obj.get_section_by_name('.rela'+section.name).iter_relocations():
                    t = syms.get_symbol(r['r_info_sym'])
                    check(obj.get_section(t['st_shndx']).name == sec.name and t['st_value'] == 0,
                          'dispatch relocation')
                    links.append([r['r_offset'], r['r_info_type'], r['r_addend']])
                result[key+'_table'] = section.data(), links
        return result


# Site offsets, relative to each FDE or STT_FUNC. The tuple has the node's
# calling convention. The array shifts the three input registers.
CASES = {
    'node': ((0x8a6, 0x8c5, 0xad4), (0xb6d, 0xb8a), 0x260, {
        0x891: 'mov rsi, qword ptr [rsp + 0xdc8]',
        0x899: 'mov rdi, qword ptr [rsp + 0x28]', 0x89e: 'lea rdx, [rsp + 0x110]',
        0x8ac: 'mov qword ptr [rsp + 0x50], rax', 0x8b1: 'mov qword ptr [rsp + 0x48], rdx',
        0xa27: 'mov rax, qword ptr [rsp + 0x50]', 0xa2c: 'mov qword ptr [rsp + 0x4e8], rax',
        0xa34: 'mov rax, qword ptr [rsp + 0x48]', 0xa39: 'mov qword ptr [rsp + 0x4f0], rax',
        0xab7: 'lea rsi, [rsp + 0x260]'}),
    'tuple': ((0x8d9, 0x8fc, 0xb26), (0xbb1, 0xbc3), 0xdc8, {
        0x8c4: 'mov rsi, qword ptr [rsp + 0xd90]',
        0x8cc: 'mov rdi, qword ptr [rsp + 0x30]', 0x8d1: 'lea rdx, [rsp + 0x130]',
        0x8df: 'mov qword ptr [rsp + 0x40], rax', 0x8e4: 'mov qword ptr [rsp + 0x38], rdx',
        0xaab: 'mov rax, qword ptr [rsp + 0x40]', 0xab0: 'mov qword ptr [rsp + 0x1050], rax',
        0xab8: 'mov rax, qword ptr [rsp + 0x38]', 0xabd: 'mov qword ptr [rsp + 0x1058], rax',
        0xb09: 'lea rsi, [rsp + 0xdc8]'}),
    'array': ((0x8cc, 0x8e4, 0xb0b), (0xb96, 0xba8), 0xdd8, {
        0x8af: 'mov rdx, qword ptr [rsp + 0xda0]', 0x8b7: 'lea rdi, [rsp + 0x150]',
        0x8bf: 'mov rsi, qword ptr [rsp + 0x28]', 0x8c4: 'lea rcx, [rsp + 0x130]',
        0x93a: 'movaps xmm0, xmmword ptr [rsp + 0x150]',
        0x942: 'movaps xmmword ptr [rsp + 0x40], xmm0',
        0xa9d: 'movaps xmm0, xmmword ptr [rsp + 0x40]',
        0xaa2: 'movups xmmword ptr [rsp + 0x1060], xmm0',
        0xaee: 'lea rsi, [rsp + 0xdd8]'}),
}


def trace(raw, base, table, mode, rel):
    calls, pads, output, expected = CASES[mode]
    lsda, rows = sites(table)
    ins = decode(raw, base)
    for (pc, pad, label) in zip(calls, [pads[0], pads[0], pads[1]],
                                ['query', 'finish', 'accept'], strict=True):
        route(ins, rows, pc, pad)
        reject(route, ins, rows, pc, pad+1)
        i = ins[pc]
        if base:
            if label == 'accept':
                check(i.op_str == hex({0x593be40:0x51fa7a0, 0x593cad0:0x5b65c60}[base]), label)
            else:
                check(i.address+i.size+i.disp == (0x64e5b68 if label=='query' else 0x64e5b70), label)
        else:
            check([pc+i.disp_offset, 9, -4, label] in rel, label)
    def validate(decoded):
        cursor = min(expected)
        path = []
        while cursor <= calls[-1]:
            check(cursor in decoded and cursor not in path, 'broken path')
            path.append(cursor)
            i = decoded[cursor]
            if cursor in expected:
                check(i.mnemonic+' '+i.op_str == expected[cursor], (mode, hex(cursor)))
            if i.mnemonic == 'jmp':
                cursor = i.operands[0].imm-base
            else:
                check(not i.mnemonic.startswith(('j','ret')), 'unexpected control flow')
                cursor += i.size
        check(set(expected).union(calls) <= set(path), 'skipped effect')
        return path
    path = validate(ins)
    for pc in expected:
        bad = bytearray(raw)
        bad[pc+ins[pc].size-1] ^= 1
        reject(validate, decode(bytes(bad), base))
    widths = [i.operands[1].imm for i in ins.values() if i.mnemonic=='mov'
              and i.op_str.startswith('edx, 0x') and i.operands[1].imm>=128]
    check(widths == [704,600,144,600,256,648]+[296]*8+[584,584,600,600], 'immediates')
    return dict(calls=calls, pads=pads, base=output, widths=widths, lsda=lsda,
                path=[[hex(p), ins[p].bytes.hex()] for p in path],
                controls=len(expected)+3)


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE, 'node')
    print('RE-006 #3915', NODE)
    image = ELFFile(io.BytesIO(node))
    def read(va, size):
        p, = image.address_offsets(va, size)
        return node[p:p+size]
    fdes = {r['start']:r for r in eh_frame_records(node)[1]}
    blob, results = bytearray(), []
    for mode in ('tuple', 'array'):
        obj = build(mode == 'array')
        check(obj == build(mode == 'array'), 'second build')
        print(mode, 'two builds and host tests')
        for key, a in [('high',0x593be40), ('low',0x593cad0)]:
            row = fdes[a]
            native = read(a, row['end']-a)
            raw, rel, tab = obj[key]
            item = compare(a, native, obj[key], len(blob))
            blob.extend(raw)
            item.update(mode=mode, fde=row, probe=trace(raw,0,tab,mode,rel))
            if mode == 'tuple':
                item['node'] = trace(native,a,read(row['lsda'],256),'node',[])
            results.append(item)
    total = sum(r[k]['controls'] for r in results for k in ('node','probe') if k in r)
    print(len(blob),'Rust bytes,',total,'controls')
    for name, data in [('query.bin',blob),('query.json',(json.dumps(
            dict(node=NODE,results=results),separators=(',',':'))+'\n').encode())]:
        p = HERE2/name
        if args.write:
            p.write_bytes(data)
        check(p.read_bytes()==data, name)


if __name__=='__main__':
    main()
