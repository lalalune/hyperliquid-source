"""RE-004 #3908. Spot books by either token, ELF virtual addresses."""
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
FILTER, RESERVE, GROW = 0x234c8e0, 0x231e050, 0x231dc90
ROLES = {
    FILTER: '6select17h',
    RESERVE: '21do_reserve_and_handle17h',
    GROW: '11finish_grow17h',
}
WINDOW_PREFIX = 'node115-re004-spot-pair-books-'
LOCATION = 0x642fa68
SLOTS = {
    'panic_bounds_check': (0x64df620, 0x1680cbf),
    '_rjem_malloc': (0x64df480, 0x6355830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    '_rjem_rallocx': (0x64df580, 0x635a790),
    '_rjem_realloc': (0x64df588, 0x635a7a0),
    '_rjem_mallocx': (0x64df590, 0x63577f0),
    'handle_error': (0x64df498, 0x141e264),
}


def objects(path):
    result = {}
    for p in path.glob('books.books*.rcgu.o'):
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
    model = Image(path / 'books')
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name('.symtab')
    linked = {s.name: s['st_value'] for s in syms.iter_symbols()}
    objs = objects(path)
    refs = {'_Unwind_Resume': (4, 0x63f0a50)}
    refs.update({k: (9, v[0]) for k, v in SLOTS.items()})
    for va, (_, name, sec) in objs.items():
        refs[name] = refs[sec.name] = (4, va)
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
            if 'panic_bounds_check' in label:
                label = 'panic_bounds_check'
            if label.startswith('anon.'):
                refs[label] = (2, LOCATION)
            kind, base = refs[label]
            check(f['kind'] == kind and f['addend'] == -4, 'operand')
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
        if va == FILTER:
            check(bases == [0x64df480, RESERVE, LOCATION, 0x64df620, LOCATION,
                            0x64df620, 0x64df498, 0x64df4a0, 0x63f0a50], 'collector call graph')
            matches = [a for a, fs in node.frames.items() if fs[0]['end'] - a == len(raw)
                       and compare(raw, node.code(a), masks)['relocation_qualified']]
            record['masked_matches'] = [hex(a) for a in matches]
            check(matches == [FILTER], 'nonunique collector')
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
    check(dyn[LOCATION] == (8, 0x432b6f) and
          node.read(0x432b6f, 19, '.rodata') == b'l1/src/spot_meta.rs' and
          node.read(LOCATION+8, 16, '.data.rel.ro') == struct.pack('<QII', 19, 590, 25),
          'bounds location')
    caller = {i.address: i for i in node.instructions(0x2bb33a0)}
    call = caller[0x2bb350a]
    check(call.mnemonic == 'call' and Q['direct'](call) == FILTER, 'incoming call')
    check(caller[0x2bb34ce].operands[1].mem.disp == 0x3ae0 and
          caller[0x2bb34d5].operands[1].mem.disp == 0x3ae8 and
          caller[0x2bb34dc].operands[1].mem.scale == 8 and
          caller[0x2bb34e0].operands[1].imm == 5, 'book array stride')
    context = {hex(a): ins.bytes.hex() for a, ins in caller.items()
               if 0x2bb34c4 <= a <= call.address}
    blob, records = analyze(node, out / 'a')
    check((blob, records) == analyze(node, out / 'b'), 'build drift')
    _, _, alt = objects(out / 'wrong')[FILTER]
    primary = blob[:len(node.code(FILTER))]
    edits = [i for i, (a,b) in enumerate(zip(primary, alt.data(), strict=True)) if a != b]
    check(len(edits) == 2 and all(primary[i] == 8 and alt.data()[i] == 16 for i in edits),
          f'wrong token offsets {edits}')
    check(not compare(alt.data(), node.code(FILTER), records[0]['relocations'])
          ['relocation_qualified'], 'bad token accepted')
    doc = dict(control_diff=edits, control_sha256=sha(alt.data()), target_sha256=Q['SHA'],
               caller=hex(call.address), context=context, location=hex(LOCATION),
               external=D['external_edges'](node), slots=SLOTS, records=records,
               source_sha256=sha((HERE/'books.rs').read_bytes()),
               readers={str(path.relative_to(ROOT)): sha(path.read_bytes())
                        for path in (D['READER'], DROP)})
    return blob, doc


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records[:1]):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"Spot books matching either token ({r['start']:#x})",
                            component="assets", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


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
    print("Rejected third word in place of second (offsets", doc["control_diff"], "), shifted bodies, bit flips and redirected references")
