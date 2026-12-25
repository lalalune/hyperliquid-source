"""Place the two clock bodies on an image missing both text ranges.

Only independently built code, object order, unrelated FDEs, dynamic linkage,
and immutable data may supply new destinations.
"""
from collections import defaultdict
import json
import struct
from clock_model import (DIGEST, HERE, HOLD, ROOT, ROOTS, Image, cleared, frame,
                         only, operand, require, sha, uc)


def blinded(fill):
    raw = bytearray((ROOT/uc.TARGET).read_bytes())
    require(sha(raw) == DIGEST, 'Linux #115 digest')
    text = only((s for s in uc.sections(raw) if s['name'] == '.text'), 'code section')
    for start, end in HOLD:
        pos = text['offset'] + start - text['address']
        raw[pos:pos+end-start] = bytes([fill]) * (end-start)
    return Image(bytes(raw), HOLD)


def code_matches(image, by_size, c):
    blob = bytes.fromhex(c['raw'])
    masks = [f['offset'] for f in c['fields']]
    require(len(blob) == c['size'] and sha(blob) == c['hash'], 'compiled helper digest')
    require(cleared(blob, masks) == blob, 'helper carries filled displacements')
    return [a for a in by_size[len(blob)]
            if cleared(image.read('.text', a, len(blob)), masks) == blob]


def place_code(image, code, control, layout):
    by_size = defaultdict(list)
    for a, fde in image.elf.fdes.items():
        if not any(a < hi and fde['end'] > lo for lo, hi in HOLD):
            by_size[fde['end']-a].append(a)
    dest, candidates = {}, {}
    for name in ('sub', 'result', 'option', 'cleanup', 'drop', 'repr', 'date'):
        hits = code_matches(image, by_size, code[name])
        candidates[name] = [hex(v) for v in hits]
        dest[name] = only(hits, name)
    pieces = [bytes.fromhex(x) for x in layout['literals']]
    label = only(image.hits('.rodata', b''.join(pieces)), 'Chrono literal run')

    def formatters(c, run):
        raw_hits = code_matches(image, by_size, c)
        field = only((f for f in c['fields'] if f['offset'] == run['label_offset']), 'type-name field')
        require(field['kind']==2 and field['addend']==-4, 'type-name relocation')
        by_string = {}
        for a in raw_hits:
            dest = operand(image.read('.text',a,c['size']),a,field)
            if image.contains('.rodata',dest,len(pieces[0])) and image.read('.rodata',dest,len(pieces[0])) == pieces[0]:
                by_string[a] = dest
        return dict(bytes=c['size'], hits=[hex(v) for v in raw_hits],
                    type_literals={hex(k):hex(v) for k,v in by_string.items()},
                    selected=[hex(k) for k,v in by_string.items() if v==label])

    positive = formatters(code['system_error'], layout)
    negative = formatters(control['code']['system_error'],control['chrono_layout'])
    dest['system_error'] = int(only(positive['selected'], 'SystemTimeError by literal context'),16)
    require(not negative['selected'], 'formatter control admitted by neighbouring literals')

    # The six-byte format shim aliases many indirect jumps. Resolve its own
    # single relocation by the unique Repr formatter and its GOT cell.
    shim = code['debug']
    hits = code_matches(image, by_size, shim)
    ref = only(shim['fields'], 'format thunk relocation')
    require(ref['role'] == 'repr' and ref['kind'] == 9, 'format thunk binding')
    got = only(image.got[dest['repr']], 'Repr formatter GOT')
    valid = [a for a in hits if operand(image.read('.text', a, shim['size']), a, ref) == got]
    dest['debug'] = only(valid, 'I/O error format thunk')
    # Utc::now calls both sub_timespec and Timespec::now. The latter is
    # withheld as well. Infer its address from the neighbouring compiler
    # section, alignment and the independent match for sub_timespec.
    ts, sub = code['timespec'], code['sub']
    require(ts['member'] == sub['member'] and ts['section'] == sub['section']+2,
            'compiler section neighbours')
    alignment = ts['alignment']
    require(alignment == 16, 'Timespec alignment')
    end = dest['sub'] + sub['size']
    predicted = (end+alignment-1) & -alignment
    require(predicted == ROOTS['timespec'][0], 'timespec alignment prediction')
    require(not any(end <= pc < predicted for pc in image.elf.fdes), 'intervening FDE')
    dest['timespec'] = predicted
    meta = dict(hits=candidates,
                format_shim=dict(before=len(hits), got=hex(got), unique=hex(dest['debug'])),
                formatter=positive, control=negative, label=hex(label),
                clock=dict(previous=hex(dest['sub']), end=hex(end),
                           alignment=alignment, predicted=hex(predicted)))
    return dest, meta


def place_data(image, constants, dest, run):
    record = {}
    for name, c in constants.items():
        raw = bytes.fromhex(c['body'])
        if not c['pointers']:
            copies = list(image.hits('.rodata', raw))
            if name == 'message':
                nodes = run['sections']
                pieces = [bytes.fromhex(v['data']) for v in nodes]
                require(len(pieces) == 5 and pieces[2] == raw and
                        nodes[2]['section'] == run['message_section'], 'anonymous run')
                offset = sum(map(len, pieces[:2]))
                base = only(image.hits('.rodata', b''.join(pieces)), 'literal neighbourhood')
                value = base + offset
                require(value in copies and len(copies)>1, 'same literal text')
                entry = dict(copies=len(copies), neighbourhood=hex(base),
                             offset=offset, extent=sum(map(len,pieces)))
            else:
                value = only(copies, name)
                entry = dict(copies=len(copies))
        else:
            # Search for the complete file representation. Absolute pointer
            # evidence comes from the separate R_X86_64_RELATIVE records.
            pointers = {}
            for item in c['pointers']:
                require(item['kind'] == 1, 'data pointer is not R_X86_64_64')
                if 'code' in item:
                    pointer = dest[item['code']]
                else:
                    text = bytes.fromhex(item['literal'])
                    require(len(text) == struct.unpack_from('<Q', raw, 8)[0], 'slice length')
                    pointer = only(image.hits('.rodata', text), 'string at '+name)
                pointers[item['offset']] = pointer
            candidates = [a for a in image.hits('.data.rel.ro', raw) if a % 8 == 0]
            matches = [a for a in candidates if pointers == {
                k:image.pointer[a+k] for k in range(0,len(raw),8) if a+k in image.pointer}]
            value = only(matches, name)
            entry = dict(copies=len(candidates), pointers={str(x):hex(y) for x,y in pointers.items()})
        dest[name] = value
        record[name] = dict(entry, address=hex(value), bytes=len(raw))
    return record


def write_field(raw, start, field, dst):
    k = field['offset']
    require(field['addend'] == -4 and field['kind'] in (2,4,9), 'unexpected root relocation')
    require(raw[k:k+4] == bytes(4), 'nonzero object field')
    struct.pack_into('<i', raw, k, dst + field['addend'] - start - k)
    require(operand(raw, start, field) == dst, 'relocation evaluation')


def place(image, compiler):
    data = compiler['builds']['41']
    source = data['code']
    control = compiler['builds']['38']
    second = control['code']
    dest, code = place_code(image, source, control, data['chrono_layout'])
    constants = place_data(image, data['data'], dest, compiler['literal_run'])
    # Independent address calculation via the generated UTC source records.
    layout = data['chrono_layout']
    start = dest['utc_epoch'] - len(bytes.fromhex(data['data']['system_table']['body']))
    for key in layout['relro']:
        require(start == dest[key], 'competing Chrono data run '+key)
        start += len(bytes.fromhex(data['data'][key]['body']))
    code['system_table_before_path'] = hex(dest['utc_epoch'] - 32)
    require(dest['epoch'] == int(code['label'],16)+sum(len(bytes.fromhex(x)) for x in layout['literals'][:2]),
            'UTC epoch string order')
    path = bytes.fromhex(data['data']['utc_epoch']['pointers'][0]['literal'])
    suffix = b'/src/offset/utc.rs'
    require(path.endswith(suffix), 'UTC path structure')
    siblings = ['format/parse.rs','naive/date/mod.rs','offset/fixed.rs']
    code['path_witnesses'] = {s:hex(only(image.hits('.rodata', path[:-len(suffix)]+b'/src/'+s.encode()+b'\0'),s)) for s in siblings}
    # Preserve the misleading unique helper match from a different CGU.
    # It has its own vtable but fails both independent order constraints.
    negative = code['control']
    alt = dict(dest,system_error=int(only(negative['hits'],'control helper'),16))
    place_data(image, data['data'], alt, compiler['literal_run'])
    require(alt['system_table'] != dest['system_table'], 'control table repeated')
    negative['table'] = hex(alt['system_table'])
    windows, prediction = [], bytearray()
    for key, (start, n) in ROOTS.items():
        c = source[key]
        require(c['size'] == n and c['raw'] == second[key]['raw'], 'compiler lengths and control')
        require(image.elf.fdes[start]['end'] == start+n, 'complete root FDE')
        fde = frame(image, start)
        fields = []
        raw = bytearray.fromhex(c['raw'])
        require(sha(raw) == c['hash'], 'compiler text')
        for f in c['fields']:
            role = f['role']
            if role in ('clock_gettime', '__errno_location'):
                slot = only(image.extern[role], role)
                target = role
                kind = 'import GOT'
            elif role == '_Unwind_Resume':
                slot = image.plt[role]
                target = role
                kind = 'PLT'
            else:
                value = dest[role]
                target = hex(value)
                slot = only(image.got[value], role+' GOT') if f['kind']==9 else value
                kind = {2:'constant',4:'direct code',9:'code GOT'}[f['kind']]
            write_field(raw, start, f, slot)
            fields.append(dict(offset=f['offset'], kind=f['kind'], role=role, via=kind,
                               operand=hex(slot), target=target))
        windows.append(dict(role=key, start=hex(start), length=n, source_offset=len(prediction),
                            fields=fields, compiler_sha256=c['hash'], prediction_sha256=sha(raw),
                            frame=fde, frame_matches=fde==data['link']['roots'][key]['frame']))
        prediction.extend(raw)
    return bytes(prediction), dict(node_sha256=DIGEST, code=code, constants=constants,
                                   windows=windows, placed_sha256=sha(prediction))


def predict():
    compiler = json.loads((HERE/'compiler.json').read_bytes())
    x = place(blinded(0), compiler)
    require(x == place(blinded(204), compiler), '00 and cc forecasts differ')
    return x


if __name__ == '__main__':
    blob, material = predict()
    print('Both fills agree',len(blob),sha(blob))
    print(json.dumps(material,indent=2))
