"""Compare two offline rustc builds, preserving unplaced bytes and relocations."""
import argparse
import json
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

from inventory import HERE, ROOT, check, own, sha
from byte_progress import compare


def objects(directory):
    found = {}
    for path in sorted(directory.glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name('.symtab')
            for s in symbols.iter_symbols():
                if s['st_shndx'] == 'SHN_UNDEF' or not s['st_size']:
                    continue
                if '10FeeRateMapNt' in s.name and '13ReadRefReader' in s.name and '11Deserialize11deserialize' in s.name:
                    key = 'wrapper'
                elif '15FeeRateMapSerde' in s.name and '26deserialize_newtype_struct' in s.name:
                    key = 'callee'
                elif s['st_size'] == 15 and s.name.startswith('anon.'):
                    if elf.get_section(s['st_shndx']).data() == b'FeeRateMapSerde':
                        found[s.name] = b'FeeRateMapSerde'
                    continue
                else:
                    continue
                section = elf.get_section(s['st_shndx'])
                check(key not in found and s['st_info']['type'] == 'STT_FUNC' and
                      s['st_value'] == 0 and section.data_size == s['st_size'], s.name)
                relocs = []
                for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
                    symbol = symbols.get_symbol(r['r_info_sym'])
                    name = symbol.name or elf.get_section(symbol['st_shndx']).name
                    relocs.append(dict(offset=r['r_offset'], width=4, type=r['r_info_type'],
                                       addend=r['r_addend'], symbol=name))
                found[key] = s.name, section.data(), relocs
    _, _, reloc = found['wrapper']
    check(found[reloc[0]['symbol']] == b'FeeRateMapSerde', 'literal symbol')
    check(reloc[1]['symbol'] == found['callee'][0], 'actual callee symbol')
    return {key: found[key] for key in ('wrapper', 'callee')}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('tif', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    check(args.dirs[0].resolve() != args.dirs[1].resolve(), 'separate builds required')
    compiled = objects(args.dirs[0])
    check(compiled == objects(args.dirs[1]), 'unstable builds')
    image = own.Image(own.TARGET.read_bytes())
    end = dict(own.load_fdes(image.data))

    def read(a, n):
        offset = image.offset(a)
        return image.data[offset:offset+n]

    def body(a):
        return read(a, end[a]-a)

    def ref(a, offset):
        return a + offset + 4 + int.from_bytes(read(a+offset, 4), 'little', signed=True)

    records = []
    for key, a in [('wrapper', 0x36a5440), ('callee', 0x2f58790)]:
        symbol, source, reloc = compiled[key]
        target = body(a)
        metrics = compare(source, target, reloc)
        if key == 'wrapper':
            check([(r['offset'], r['type'], r['addend']) for r in reloc] == [(11, 2, -4), (26, 4, -4)],
                  'unexpected compiler fields')
            check(ref(a, 11) == 0x79d4bf and read(ref(a, 11), 15) == b'FeeRateMapSerde'
                  and ref(a, 26) == 0x2f58790 and metrics['relocation_qualified'], 'operand binding')
            for i in range(len(source)):
                bad = bytearray(source)
                bad[i] ^= 1
                check(compare(bad, target, reloc)['relocation_qualified'] == (11 <= i < 15 or 26 <= i < 30),
                      'mutation at ' + str(i))
            check(not compare(source, target, reloc[:1])['relocation_qualified'], 'missing PLT32')
            try:
                compare(source[:-1], target, reloc)
            except ValueError:
                pass
            else:
                raise ValueError('short body')
        records.append(dict(start=a, end=end[a], symbol=symbol, source_hex=source.hex(),
                            source_offset=0, source_body_sha256=sha(source),
                            target_hex=target.hex(), relocations=reloc, **metrics))
        print(key, hex(a), len(source), metrics['raw_equal_bytes'], metrics['relocation_bytes'],
              metrics['relocation_qualified'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = {}
    for a in (0x304f770, 0x30673b0, 0x31d8560, 0x337dc30, 0x51002f0):
        calls[hex(a)] = [hex(pc) for pc, _, name, op in md.disasm_lite(body(a), a)
                         if name == 'call' and op == ('0x51ad190' if a == 0x51002f0 else '0x36a5440')]
        check(calls[hex(a)], hex(a))
    a = 0x51ad190
    lens, pointers = ref(a, 12), ref(a, 23)
    check((lens, pointers) == (0x91fe90, 0x64a3f00), 'TIF tables')
    strings = [read(image.relative[pointers+8*i], n).decode()
               for i, n in enumerate(struct.unpack('<5Q', read(lens, 40)))]
    check(strings == ['Alo', 'Ioc', 'Gtc', 'FrontendMarket', 'LiquidationMarket'], strings)
    check(image.relative[0x64a1bf0] == 0x51002f0, 'Option::fmt slot')
    with args.tif.open('rb') as stream:
        obj = ELFFile(stream)
        code = obj.get_section_by_name('.text.tif').data()
        fields = [(r['r_offset'], r['r_info_type'], r['r_addend'])
                  for r in obj.get_section_by_name('.rela.text.tif').iter_relocations()]
    check(len(code) == len(body(a)) == 47 and fields == [(9, 2, -4), (20, 2, -4)], 'TIF control')
    check(not compare(code, body(a), [])['raw_equal'], 'different TIF table addressing')
    result = dict(sha256=own.SHA, calls=calls, records=records,
                  tif=dict(strings=strings, target_hex=body(a).hex(), source_hex=code.hex(),
                           source_relocations=fields, raw=compare(code, body(a), [])))
    content = json.dumps(result, indent=2) + '\n'
    if args.write:
        (HERE / 'comparison.json').write_text(content, encoding="utf-8")
        (HERE / 'wrapper.bin').write_bytes(compiled['wrapper'][1])
    check((HERE / 'wrapper.bin').read_bytes() == compiled['wrapper'][1], 'compiled excerpt drift')
    check((HERE / 'comparison.json').read_text(encoding="utf-8") == content, 'comparison drift')
    print('comparison.json', sha(content.encode()))


if __name__ == '__main__':
    main()
