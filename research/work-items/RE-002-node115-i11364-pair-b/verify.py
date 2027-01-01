"""RE-002 #11364. Inspect two clean ThinLTO outputs, print deterministic raw evidence."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u
from unwind_compare_115 import require

BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
PROBE = ROOT / 'research/work-items/RE-010-i3919-exchange-begin-block-l1map-collect/probe'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Target -> (caller FDE start, direct call instruction)
CALLERS = {0x2cfb470: (0x2af6580, 0x2af6ee4), 0x2cfc3e0: (0x2bdf8f0, 0x2be37dc),
           0x3bcb9a0: (0x4224b30, 0x42254aa), 0x3bcc440: (0x44ad9e0, 0x44ade1e),
           0x4d55b50: (0x5a71d90, 0x5a71e00), 0x4d55e30: (0x4dfe6d0, 0x4dff081)}
FIELDS = (65, 105, 167, 218, 270, 289, 342, 350)
ROLES = ('SpecFromIter', 'dedup_by', 'BTreeMap', 'shrink_to', 'insertion_sort_shift_left',
         'driftsort_main', '_rjem_sdallocx', '_Unwind_Resume')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def key(row):
    return sha(repr([row[k] for k in u.FIELDS]).encode())[:16]


def inputs():
    rows = {}
    for part in ('fp-staking', 'fp-exchange', 'exact-copies-differing-callees'):
        path = ROOT / f'research/byte-windows/{part}.json'
        for r in json.loads(path.read_bytes())['windows']:
            s = r['start']
            if s in CALLERS:
                require(s not in rows and r['target'] == 'node115' and r['end'] == s + 354, 'registry')
                rows[s] = dict(shard=part, id=r['id'], component=r['component'],
                               body_sha256=r['target_body_sha256'], source_sha256=r['source']['body_sha256'])
    require(rows.keys() == CALLERS.keys(), 'registry coverage')
    with (BULK / 'results.tsv').open() as f:
        ledger = [r for r in csv.DictReader(f, delimiter='\t', strict=True) if int(r['start'], 16) in CALLERS]
    require(len(ledger) == 6 and {int(r['start'], 16) for r in ledger} == rows.keys(), 'ledger')
    for r in ledger:
        require((r['result'], r['record'], r['harness'], r['symbol'], r['literal']) ==
                ('padding', 'abb006aabe9d95f1', '1238', '11660', '322'), 'prior mismatch')
    with (BULK / 'symbols.tsv').open() as f:
        symbol, = [name for i, name in csv.reader(f, delimiter='\t', strict=True) if i == '11660']
    with (BULK / 'harnesses.tsv').open() as f:
        require(any(line.startswith(f"1238\t{PROBE.relative_to(ROOT)}@16\t") for line in f), 'harness')
    return rows, symbol


def candidate(out, n, prior):
    found = []
    for path in (out / f'test{n}/x86_64-unknown-linux-gnu/release/deps').glob('exch.exch.*.rcgu.o'):
        o = u.Object(path.read_bytes())
        for names, sec, at, size in o.functions():
            if any(s.startswith(prior.rsplit('17h', 1)[0] + '17h') for s in names):
                found.append((path, o, names, sec, at, size))
    (path, o, (symbol,), sec, at, size), = found
    require((at, size) == (0, 354) and (n != 16 or symbol == prior), 'symbol extent')
    code, masks = o.body(sec, at, size)
    require(masks == tuple((i, 4) for i in FIELDS), 'text masks')
    rels = []
    for i, role in zip(FIELDS, ROLES):
        kind, sym, add = o.relocations(sec)[i]
        name = o.symbol(sym)
        indirect = i in (289, 342)
        op = b'\xff\x15' if indirect else b'\xe8'
        require(kind == (9 if indirect else 4) and add == -4 and role in name
                and code[i-len(op):i] == op, 'call relocation')
        rels.append([i, kind, add, name])
    frame = o.frame(sec, at)
    places = list(o.frame_places())
    eh, pos, end, (cie, _), c = o._sites[sec, at]
    blob, reloc = o.section(eh), o.relocations(eh)
    require(places[-1] == (sec, at) and end == len(blob) and o.sh[eh][8] == 8, 'last FDE')
    require(o.place(reloc[pos+8]) == (sec, at), 'initial location')
    table, off = o.place(reloc[pos+17])
    require(off == 0 and o.section_name(table) == '.gcc_except_table.' + symbol
            and not o.relocations(table), 'LSDA binding')
    slot, off = o.place(reloc[c+19])
    kind, sym, add = o.relocations(slot)[off]
    require((kind, o.symbol(sym), add) == (1, 'rust_eh_personality', 0), 'personality')
    used = 16 + u.program_end(frame['cfa'])
    require(used == 49 and end == (pos + used + 7) // 8 * 8, 'alignment')
    require((len(places), pos, end) == ((3, 96, 152) if n == 16 else (11, 444, 496)), 'position')
    result = dict(cgu=n, file=path.name, object_sha256=sha(o.data), symbol=symbol,
                  text_sha256=sha(code), relocations=rels, eh_frame=blob.hex(),
                  fde_ordinal=len(places), fde_count=len(places), cie_offset=c, cie=cie.hex(),
                  fde_offset=pos, end=end, fde=blob[pos:end].hex(), nops=end-pos-used,
                  lsda_section=o.section(table).hex(), record=key(frame))
    return result, code, frame


def place_fde(obj, linked):
    # Link only the CIE backlink, initial_location and LSDA. Keep length and every nop.
    c, p, l = linked['cie_va'], linked['fde'], linked['lsda_va']
    data = bytearray.fromhex(obj['fde'])
    struct.pack_into('<Ii', data, 4, p+4-c, linked['start']-p-8)
    struct.pack_into('<i', data, 17, l-p-17)
    return bytes(data)


def check_record(obj, frame, linked, cie, fde, table, slot):
    patch = bytearray.fromhex(obj['cie'])
    struct.pack_into('<i', patch, 19, slot-linked['cie_va']-19)
    require(bytes(patch) == cie, 'CIE placement')
    require(place_fde(obj, linked) == fde, 'FDE placement')
    require(bytes.fromhex(obj['lsda_section']) == table and table[:26] == linked['lsda']
            and table[:2] == b'\xff\xff' and linked['types'] == (), 'LSDA bytes')
    require(not u.differences(frame, linked), 'decoded fields')


def check_text(code, body, va, dests):
    require(u.same_code(code, [(i, 4) for i in FIELDS], body), 'literal text')
    require([va+i+4+struct.unpack_from('<i', body, i)[0] for i in FIELDS] == dests, 'call destinations')


def flipped(blob, i):
    return blob[:i] + bytes([blob[i] ^ 1]) + blob[i+1:]


def main(out):
    registry, symbol = inputs()
    padded, before, old = candidate(out, 16, symbol)
    obj, code, frame = candidate(out, 4, symbol)
    require(code == before and key(old) == 'abb006aabe9d95f1' and key(frame) == 'e40d49855a007772',
            'candidate records')
    require(old['cfa'] == frame['cfa'] + bytes(4) and u.differences(old, frame) == ['cfa']
            and padded['lsda_section'] == obj['lsda_section'], 'padding only')
    require(u.SHA256 == SHA, 'release')
    target = u.load_target()
    h = target.secs['.eh_frame_hdr']
    header = target.data[h['offset']:h['offset']+h['size']]
    base = h['address']
    require(header[:4] == bytes.fromhex('011b033b') and
            struct.unpack_from('<iI', header, 4) == (target.secs['.eh_frame']['address']-base-4,
                                                     (len(header)-12)//8), 'header encodings')
    reloc = target.secs['.rela.dyn']
    rela = target.data[reloc['offset']:reloc['offset']+reloc['size']]
    require(rela.count(struct.pack('<QQq', 0x64efa28, 8, 0x5cad7b0)) == 1, 'personality RELATIVE')
    rows, controls = [], []

    def reject(label, func, *args):
        try:
            func(*args)
        except ValueError as error:
            controls.append([label, str(error)])
        else:
            raise ValueError('control accepted ' + label)

    for va, (caller, call) in CALLERS.items():
        r = target.frame(va)
        c, p, l = r['cie_va'], r['fde'], r['lsda_va']
        pair = struct.pack('<ii', va-base, p-base)
        index = header.index(pair, 12) - 12
        require(index % 8 == 0 and c == 0x103d604 and r['range'] == 354, 'header/FDE')
        cie, fde = target._record_bytes(c), target._record_bytes(p)
        slot = target.cies[c]['personality_slot']
        require(slot == 0x64efa28 and target.slots[slot] == 'rust_eh_personality' and r['personality'] == frame['personality'],
                'personality binding')
        at = target._offset('.gcc_except_table', l)
        table = target.data[at:at+28]
        check_record(obj, frame, r, cie, fde, table, slot)
        prior_fde = place_fde(padded, r)
        require(u.cause(old, r) == 'padding' and len(fde) == 52 and
                prior_fde == struct.pack('<I', 52) + fde[4:] + bytes(4), 'baseline')
        body = target.body(va, 354)
        require(sha(body) == registry[va]['body_sha256'], 'registered target')
        dests = [va+i+4+struct.unpack_from('<i', body, i)[0] for i in FIELDS]
        check_text(code, body, va, dests)
        got = {hex(x): target.slots[x] for x in dests[5:7]}
        ins = target.body(call, 5)
        require(caller <= call < call+5 <= target.fdes[caller]['end'] and
                ins == b'\xe8' + struct.pack('<i', va-call-5), 'caller')
        dis = subprocess.check_output(['objdump', '-d', '--no-show-raw-insn',
                f'--start-address={caller}', f'--stop-address={call+5}', u.TARGET], cwd=ROOT, text=True)
        require(dis.splitlines()[-1].split()[:3] == [f'{call:x}:', 'call', f'{va:x}'], 'instruction xref')
        rows.append(dict(va=hex(va), end=hex(va+354), registry=registry[va], caller=hex(caller),
                         call=hex(call), instruction=ins.hex(), text=body.hex(), raw_equal=sum(
                             a == b for a, b in zip(code, body)), destinations=list(map(hex, dests)),
                         relative_slots=got, header_index=index//8, header_pair=pair.hex(), cie_va=hex(c),
                         fde_va=hex(p), fde=fde.hex(), prior_placed=prior_fde.hex(), lsda_va=hex(l), lsda_plus_align=table.hex(),
                         prior=u.cause(old, r), current=u.cause(frame, r), record=key(r)))
        if len(rows) == 1:
            for label, bad in [('length', 0), ('CIE backlink', 4), ('initial PC', 8), ('range', 12),
                               ('LSDA pointer', 17), ('CFA operand', 23), ('last nop', 51)]:
                reject(label, check_record, obj, frame, r, cie, flipped(fde, bad), table, slot)
            reject('extra padding', check_record, padded, old, r, cie, fde, table, slot)
            reject('personality', check_record, obj, frame, r, flipped(cie, 19), fde, table, slot)
            for label, bad in [('type encoding', 1), ('landing pad', 12)]:
                reject(label, check_record, obj, frame, r, cie, fde, flipped(table, bad), slot)
            reject('literal', check_text, flipped(code, 1), body, va, dests)
            reject('masked displacement', check_text, code, flipped(body, 65), va, dests)
        if len(rows) == 2:
            reject('other copy', check_text, code, body, va, [int(x, 16) for x in rows[0]['destinations']])
    require(len({tuple(r['destinations']) for r in rows}) == 6, 'distinct calls')
    files = ['Cargo.toml', 'Cargo.lock', 'base/Cargo.toml', 'base/src/lib.rs', 'exch/Cargo.toml', 'exch/src/lib.rs']
    print(json.dumps(dict(target=SHA, probe={f: sha((PROBE/f).read_bytes()) for f in files},
          objects=[padded, obj], compiled_text=code.hex(), cie=cie.hex(), personality_slot=hex(slot),
          personality_va=hex(0x5cad7b0), sites=r['sites'], types=r['types'], rows=rows, rejected=controls,
          counts=dict(windows=len(rows), literal_equal_per_window=len(code)-4*len(FIELDS),
                      body_length=len(code), raw_equal_bodies=sum(x['raw_equal']==len(code) for x in rows),
                      baseline_padding=sum(x['prior']=='padding' for x in rows),
                      placed_equal=sum(x['current']=='equal' for x in rows),
                      lsda_raw_equal=sum(x['lsda_plus_align']==obj['lsda_section'] for x in rows))), indent=2))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
