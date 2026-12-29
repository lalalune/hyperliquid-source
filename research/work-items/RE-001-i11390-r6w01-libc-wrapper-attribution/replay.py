#!/usr/bin/env python3
"""MIT: static revalidation of retained public-object measurements; no target execution."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PRIOR = ROOT / 'research/work-items/RE-002-node115-crt-plt-source-link'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def measure():
    raw = TARGET.read_bytes()
    require(sha(raw) == DIGEST, 'target digest')
    elf = ELFFile(io.BytesIO(raw))
    references = {}
    for line in (PRIOR / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        name = name.lstrip('*')
        path = PRIOR / name
        require(path.resolve().is_relative_to(PRIOR), 'reference path containment')
        require(sha(path.read_bytes()) == digest, 'prior manifest: ' + name)
        references[str(path.relative_to(ROOT))] = digest
    prior = json.loads((PRIOR / 'comparison.json').read_text(encoding="utf-8"))
    require(prior['target_sha256'] == DIGEST, 'prior target identity')

    def at(va, size):
        matches = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD'
                   and s['p_vaddr'] <= va and va + size <= s['p_vaddr'] + s['p_filesz']]
        require(len(matches) == 1, 'unique file-backed load mapping')
        seg = matches[0]
        off = seg['p_offset'] + va - seg['p_vaddr']
        return raw[off:off+size], off

    hdr = elf.get_section_by_name('.eh_frame_hdr')
    data = hdr.data()
    require(data[:4] == bytes.fromhex('011b033b'), 'supported EH header encodings')
    count = struct.unpack_from('<I', data, 8)[0]
    require(len(data) == 12 + 8 * count, 'EH header exact table extent')
    entries = {}
    for pos in range(12, len(data), 8):
        start, fde = struct.unpack_from('<ii', data, pos)
        entries.setdefault(hdr['sh_addr'] + start, []).append(hdr['sh_addr'] + fde)

    def frame(va, end):
        fdes = entries.get(va, [])
        require(len(fdes) == 1, 'unique selected FDE')
        fde = fdes[0]
        prefix, off = at(fde, 16)
        length, cie_delta, pc_delta, size = struct.unpack('<IIiI', prefix)
        require(cie_delta > 0 and fde + 8 + pc_delta == va and va + size == end, 'FDE exact bounds')
        cie, _ = at(fde + 4 - cie_delta, 17)
        require(cie[4:8] == b'\0' * 4 and b'zR\0' in cie and cie[16] == 0x1b, 'CIE pcrel sdata4 encoding')
        body, _ = at(fde, length+4)
        return dict(va=hex(fde), file_offset=off, raw_hex=body.hex(), start=hex(va), end=hex(end))

    rela = elf.get_section_by_name('.rela.plt')
    dynsym = elf.get_section(rela['sh_link'])
    imports = {r['r_offset']: (dynsym.get_symbol(r['r_info_sym']).name, r['r_info_type'])
               for r in rela.iter_relocations()}
    dso = 0x64efa20
    dso_bytes, dso_offset = at(dso, 8)
    require(struct.unpack('<Q', dso_bytes)[0] == 0, 'zero DSO file word; RELA supplies runtime addend')
    dso_relas = [dict(r.entry) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                 if r['r_offset'] == dso]
    require(len(dso_relas) == 1 and dso_relas[0]['r_info_type'] == 8
            and dso_relas[0]['r_addend'] == dso, 'DSO RELATIVE relocation')
    results = []
    for name, va, length, imported, jump_offset in [
        ('atexit', 0x63f09d0, 18, '__cxa_atexit', 13),
        ('pthread_atfork', 0x63f09f0, 16, '__register_atfork', 11),
    ]:
        rec, = [r for r in prior['records'] if r['symbol'] == name]
        require((rec['start'], rec['end']) == (va, va+length), 'prior body extent')
        body, offset = at(va, length)
        require(body[:4] == bytes.fromhex('f30f1efa') and body[jump_offset] == 0xe9, 'wrapper opcodes')
        target = va + jump_offset + 5 + struct.unpack_from('<i', body, jump_offset+1)[0]
        stub, _ = at(target, 16)
        require(stub[:2] == bytes.fromhex('ff25'), 'PLT indirect-jump opcode')
        slot = target + 6 + struct.unpack_from('<i', stub, 2)[0]
        require(imports[slot] == (imported, 7), 'named JUMP_SLOT import')
        destinations = {'__dso_handle': dso, imported: target}
        require([(f['offset'], f['kind'], f['symbol'], f['addend']) for f in rec['fields']] ==
                [(7, 2, '__dso_handle', -4), (jump_offset+1, 4, imported, -4)], 'retained object relocations')

        def compare(candidate):
            if len(candidate) != length:
                return False
            normalized = bytearray(candidate)
            for field in rec['fields']:
                off = field['offset']
                expected = destinations[field['symbol']] - (va + off) + field['addend']
                if candidate[off:off+4] != struct.pack('<i', expected):
                    return False
                normalized[off:off+4] = b'\0'*4
            return sha(normalized) == rec['unlinked_sha256']

        require(compare(body) and sha(body) == rec['sha256'], 'public-object recorded body/hash comparison')
        normalized = bytearray(body)
        for field in rec['fields']:
            normalized[field['offset']:field['offset']+4] = b'\0'*4
        require(sum(a == b for a, b in zip(body, normalized)) == rec['before_raw_equal_bytes'], 'unlinked equality count')
        for i in range(length):
            mutated = bytearray(body)
            mutated[i] ^= 1
            require(not compare(mutated), 'single-byte corruption rejected')
        require(not compare(body[:-1]) and not compare(body+b'\0'), 'extent controls')
        shifted, _ = at(va+1, length)
        require(not compare(shifted), 'wrong-start control')
        results.append(dict(symbol=name, va=hex(va), end=hex(va+length), length=length,
            file_offset=offset, target_hex=body.hex(), target_sha256=sha(body),
            fde=frame(va, va+length), prior_object=rec['sources'],
            prior_object_sha256=prior['provenance']['object_sha256'][rec['sources'][0][0]],
            inverse_relocation_view_hex=normalized.hex(), inverse_relocation_sha256=sha(normalized),
            fixed_nonrelocation_positions=length-8, recorded_unlinked_equal_positions=rec['before_raw_equal_bytes'],
            fields=rec['fields'], plt_va=hex(target), plt_hex=stub.hex(), slot_va=hex(slot),
            imported_symbol=imported, corruption_controls_rejected=length, extent_controls_rejected=2,
            wrong_start_rejected=True))
    pop, = [r for r in prior['records'] if r['symbol'] == '__popcountdi2']
    popbytes, popoff = at(pop['start'], pop['end']-pop['start'])
    require(sha(popbytes) == pop['sha256'] == pop['unlinked_sha256'], 'adjacent builtins exact hash')
    require(not entries.get(pop['start']), 'popcount has no indexed FDE start')
    gap, gapoff = at(pop['end'], 0x63f09d0-pop['end'])
    require(gap == b'\xcc'*14, 'popcount to wrapper alignment')
    gap2, _ = at(0x63f09e2, 14)
    require(gap2 == b'\xcc'*14, 'inter-wrapper alignment')
    sections = []
    for name in ('.text', '.init', '.fini', '.plt'):
        sec = elf.get_section_by_name(name)
        sections.append(dict(name=name, va=hex(sec['sh_addr']), end=hex(sec['sh_addr']+sec['sh_size']),
                             file_offset=sec['sh_offset'], size=sec['sh_size']))
    require(sections[0]['end'] == '0x63f0a00' and sections[1]['va'] == '0x63f0a00', 'text/init boundary')
    return dict(target_sha256=DIGEST, references=references, source_provenance=prior['provenance'],
        evidence_mode='Current target revalidation against retained public-object measurements; original objects unavailable in repository',
        wrappers=results, sections=sections, dso=dict(va=hex(dso),file_offset=dso_offset,raw_hex=dso_bytes.hex(),relocations=dso_relas),
        adjacent_compiler_builtins=dict(symbol='__popcountdi2', va=hex(pop['start']), end=hex(pop['end']),
            file_offset=popoff,length=len(popbytes),sha256=sha(popbytes),indexed_fde=False),
        alignment=dict(popcount_to_atexit_hex=gap.hex(),atexit_to_atfork_hex=gap2.hex()),
        totals=dict(wrapper_bytes=34, fixed_nonrelocation_positions=18, relocation_bytes=16,
                    byte_corruption_controls=34, extent_controls=4, wrong_start_controls=2),
        masks='Four 4-byte relocation fields zeroed only for inverse-relocation hash comparison; all 16 original field bytes separately checked',
        captured_binaries_executed=False, new_raw_comparison_credit=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = measure()
    path = PACKET / 'measurements.json'
    if args.write:
        path.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n', encoding="utf-8")
    else:
        require(result == json.loads(path.read_text(encoding="utf-8")), 'committed measurements replay')
    print('PASS: 34 wrapper bytes; 4 independently resolved relocation fields; 40 negative controls; retained object hashes agree')
    print('LIMIT: original public objects unavailable in repository; no fresh extraction/link, no new byte credit')


if __name__ == '__main__':
    main()
