"""RE-004 #3908. Per-row upper bound in the mark pass, ELF virtual addresses."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
DROP = ITEMS / 'RE-012-info-error-cleanup-115/census.py'
D = runpy.run_path(str(DROP))
Q = D['Q']
Image, sha, check, compare = (Q[k] for k in ('Image', 'sha', 'require', 'compare'))
GUARD, RESERVE, GROW = 0x2378490, 0x231e050, 0x231dc90
ROLES = {
    GUARD: '9from_iter17h',
    RESERVE: '21do_reserve_and_handle17h',
    GROW: '11finish_grow17h',
    D['ERROR']: 'Failure$u20$as$u20$core..ops..drop..Drop',
    D['INNER']: 'drop_in_place$LT$node115_error_drop..Inner$GT$',
    D['IO']: 'drop_in_place$LT$std..io..error..Error$GT$',
    D['NESTED']: 'drop_in_place$LT$node115_error_drop..tm..T$GT$',
}
SLOTS = {
    '_rjem_malloc': (0x64df480, 0x6355830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    '_rjem_rallocx': (0x64df580, 0x635a790),
    '_rjem_realloc': (0x64df588, 0x635a7a0),
    '_rjem_mallocx': (0x64df590, 0x63577f0),
    'handle_error': (0x64df498, 0x141e264),
}


def objects(path):
    result = {}
    for p in path.glob('node115_error_drop.node*.rcgu.o'):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            for va, role in ROLES.items():
                if role in sym.name:
                    sec = elf.get_section(sym['st_shndx'])
                    check(va not in result and sym['st_value'] == 0 and
                          sym['st_size'] == len(sec.data()), 'ambiguous or partial symbol')
                    result[va] = elf, sym.name, sec
    check(result.keys() == ROLES.keys(), 'missing compiler body')
    return result


def analyze(node, path):
    model = Image(path / 'node115_error_drop')
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name('.symtab')
    linked = {s.name: s['st_value'] for s in syms.iter_symbols()}
    objs = objects(path)
    refs = {'_Unwind_Resume': (4, 0x63f0a50)}
    refs.update({k: (9, v[0]) for k, v in SLOTS.items()})
    for va, (_, name, sec) in objs.items():
        refs[name] = refs[sec.name] = (4, va)
        if va in D['TABLES']:
            refs['.rodata.' + name] = (2, D['TABLES'][va][0])
    blob, records = bytearray(), []
    for va in ROLES:
        obj, name, sec = objs[va]
        addr = linked[name]
        raw, target = sec.data(), node.code(va)
        check(len(raw) == len(target) == len(model.code(addr)), 'FDE extent')
        node.instructions(va)
        fields = list(D['relocations'](obj, sec))
        bases = []
        for f in fields:
            label = f['symbol']
            if '7raw_vec12handle_error' in label:
                label = 'handle_error'
            kind, base = refs[label]
            check(f['kind'] == kind and (kind == 2 or f['addend'] == -4), 'operand')
            bases.append(base)
        placed = D['verify_section'](node, sec, va, '.text', fields, bases)
        cfi, other = node.cfi(va), model.cfi(addr)
        check(cfi.rstrip(b'\0') == other.rstrip(b'\0'), 'CFI mismatch')
        sites, table = node.sites(va)
        check((sites, table) == model.sites(addr) and all(not r[3] for r in sites), 'LSDA')
        masks = [{k: v for k, v in f.items() if k != 'symbol'} for f in fields]
        metrics = compare(raw, target, masks)
        check(metrics['relocation_qualified'], 'unqualified comparison')
        record = dict(**node.frame(va), name=name, source_offset=len(blob),
                      source_body_sha256=sha(raw), target_body_sha256=sha(target),
                      placed_sha256=sha(placed), relocations=masks, linked=[hex(v) for v in bases],
                      symbols=[f['symbol'] for f in fields], cfi=cfi.hex(), compiler_cfi=other.hex(),
                      sites=sites, lsda_hex=table, **metrics)
        if va in D['TABLES']:
            record['switch'] = D['jump_tables'](node, va, obj, name, fields)
        if va == GUARD:
            check(bases == [D['ERROR'], 0x64df480, RESERVE, D['ERROR'], 0x64df498,
                            0x63f0a50, 0x64df4a0, 0x63f0a50], 'collector call graph')
            matches = [a for a, fs in node.frames.items() if fs[0]['end'] - a == len(raw)
                       and compare(raw, node.code(a), masks)['relocation_qualified']]
            record['masked_matches'] = [hex(a) for a in matches]
            check(matches == [GUARD, 0x5b9ebf0], 'twin set')
            twin = node.code(matches[1])
            targets = [matches[1]+f['offset']+4+struct.unpack_from('<i', twin, f['offset'])[0]
                       for f in fields]
            check(targets == [0x5630000, 0x64df480, 0x5963a10, 0x5630000, 0x64df498,
                              0x63f0a50, 0x64df4a0, 0x63f0a50], 'twin destinations')
            record['twin_targets'] = list(map(hex, targets))
            for offset in (0x25, 0xc9):
                check(raw[offset:offset+4] == struct.pack('<I', 10001), 'unsigned bound')
                bad = bytearray(raw)
                bad[offset] ^= 1
                check(not compare(bad, target, masks)['relocation_qualified'], 'changed limit')
        records.append(record)
        blob.extend(raw)
    return bytes(blob), records


def measure(out):
    node = Image(Q['NODE'])
    elf = ELFFile(io.BytesIO(node.data))
    dyn = {r['r_offset']: (r['r_info_type'], r['r_addend'])
           for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for slot, addr in SLOTS.values():
        check(dyn[slot] == (8, addr), 'GOT destination')
    caller = {i.address: i for i in node.instructions(0x2c509b0)}
    call = caller[0x2c511f8]
    for va, expected in [(0x2c511b5, 5), (0x2c511c4, 418), (0x2c5120c, 418)]:
        check(caller[va].operands[1].imm == expected, 'stride or status')
    use = caller[0x2c51280]
    slot = use.address + use.size + use.operands[0].mem.disp
    check(use.mnemonic == 'call' and slot == 0x64e7cb8 and dyn[slot] == (8, 0x4527c00),
          'success consumer')
    context = {hex(a): ins.bytes.hex() for a, ins in caller.items()
               if 0x2c511a4 <= a <= use.address}
    check(call.mnemonic == 'call' and Q['direct'](call) == GUARD, 'incoming call')
    blob, records = analyze(node, out / 'a')
    check((blob, records) == analyze(node, out / 'b'), 'build drift')
    _, _, alt = objects(out / 'boundary')[GUARD]
    primary = blob[:len(node.code(GUARD))]
    edits = [i for i, (a,b) in enumerate(zip(primary, alt.data(), strict=True)) if a != b]
    check(edits == [0x25, 0xc9] and all(alt.data()[i] == 0x10 for i in edits),
          "compiled inclusive versus exclusive bound")
    doc = dict(boundary_diff=edits, boundary_sha256=sha(alt.data()), target_sha256=Q['SHA'], caller=hex(call.address), context=context, consumer=hex(dyn[slot][1]),
               external=D['external_edges'](node), slots=SLOTS, records=records,
               sources={path.name: sha(path.read_bytes())
                        for path in (HERE/'rows.rs', D['TAGS'].parents[1]/'Cargo.toml',
                                     D['TAGS'].parents[1]/'Cargo.lock', out/'tags.rs')},
               readers={str(path.relative_to(ROOT)): sha(path.read_bytes())
                        for path in (D['READER'], DROP, D['TAGS'])})
    return blob, doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    blob, doc = measure(args.out)
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, "stale " + name)
    print("RE-004 #115", Q["SHA"], "two builds agree", sha(blob))
    for r in doc["records"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "placements, CFI and LSDA match, non-relocation differences",
              r["non_relocation_difference_offsets"])
    print("Collector matches", doc["records"][0]["masked_matches"])
    print("Rejected changed bounds, shifted bodies, bit flips and redirected references")
