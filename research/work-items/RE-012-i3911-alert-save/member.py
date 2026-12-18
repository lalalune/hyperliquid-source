"""Unregistered JSON and MessagePack comparisons from the same writer."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
from replay_save import object_frame
sys.path.insert(0, str(HERE.parent/'RE-012-i3911-alert-writer'))
from check import (Driver, SHA256, WRITER, CHILD, PRETTY, MEMBER, compare, check_writer,
                   displacement, eh_frame_records, image, require, row, sections, sha, stable,
                   frame, unwind)

GROW, DIGITS = 0x4787e90, 0x4779320
UINT, FINISH = 0x47789c0, 0x4787da0
NUM_FIELDS = [FINISH]*4 + [GROW, FINISH]*5 + [GROW]*4
COPY, ESC, HEX = 0x64df508, 0x64e13d8, 0x64e13e0
FIELDS = [COPY, GROW, ESC, HEX, COPY, ESC, HEX, GROW, GROW, HEX, GROW, COPY,
          DIGITS, COPY, 0x7e178d, 0x6496cc0, 0x64df730] + [GROW]*7


def witness(im, units, addr, fn):
    r = row(im, units, addr, fn, 0)
    del r['source_offset']
    r['source_hex'] = fn[3].hex()
    return r


def verify_data(im, units, owner, sym, addr):
    obj, sec, pos = units.data(owner, sym)
    buf = obj.data[sec][pos:]
    if addr == 0x6496cc0:
        (offset, kind, addend, source), = obj.rela(sec)
        dep, section, start = units.data(obj, source)
        zero, length, line, col = struct.unpack('<QQII', buf)
        path = dep.data[section][start+addend:start+addend+length]
        native, ln, column = im.location(addr, im.relative())
        require((offset, kind, zero) == (0, 1, 0) and (line, col) == (ln, column) == (641, 42)
                and path.endswith(b'serde_json-1.0.152/src/ser.rs')
                and native.endswith('serde_json/src/ser.rs'), 'unreachable diagnostic')
        return dict(line=line, column=col, path_equal=path == native.encode())
    target, size = {ESC: (0x946dcc, 256), HEX: (0x946ecc, 16), 0x7e178d: (0x7e178d, 40)}[addr]
    require((target == addr or im.relative()[addr] == target) and buf[:size] == im.read(target, size),
            'GOT or literal drift')
    if addr == HEX:
        require(buf[:size] == b'0123456789abcdef', 'hex digits')
    return dict(target=target, data=buf[:size].hex())


def test_bytes(r, edges):
    addr = r['start']
    compiled = bytes.fromhex(r['source_hex'])
    def accepts(buf):
        return len(buf) == len(compiled) and compare(compiled, buf, r['relocations'])['relocation_qualified'] and all(
            displacement(addr, buf, field['offset']) == target
            for field, target in zip(r['relocations'], edges, strict=True))
    buf = bytearray.fromhex(r['target'])
    require(accepts(buf) and not accepts(buf[:-1]), 'body or edge drift')
    for pos in range(len(buf)):
        buf[pos] ^= 1
        require(not accepts(buf), 'undetected change')
        buf[pos] ^= 1


def run(im, frames, work):
    units = Driver(work/'rmp14')
    parent = units.writer()
    integer = units.child(parent, 403, 'write_uint')
    pretty = units.child(parent, 531, 'AlertConfig')
    fn = units.child(pretty, 103, 'serialize_entry')
    writer = witness(im, units, WRITER, parent)
    require(writer['comparison']['relocation_qualified'] and
            writer['source_hex'] == (HERE/'rebuilt.bin').read_bytes().hex(), 'joint writer')
    rows, helpers = [], {}
    for addr, code, edges in [(PRETTY, pretty, CHILD), (MEMBER, fn, FIELDS), (UINT, integer, NUM_FIELDS)]:
        rec = witness(im, units, addr, code)
        test_bytes(rec, edges)
        info = frames[addr]
        if addr == UINT:
            compiled = object_frame(work/'rmp14', code)
            native = frame(im.blob, info['fde'])
            require(not info['lsda'] and not code[0].data.get('.gcc_except_table.' + code[1])
                    and compiled[12:] == native[12:] + bytes(4), 'uint CFI and four DW_CFA_nop')
            cfi = dict(frame=info, source_fde=compiled.hex(), target_fde=native.hex())
        else:
            cfi = unwind(im, work/'rmp14', code, info)
        rec.update(destinations=edges, unwind=cfi)
        rows.append(rec)
    bindings = []
    for (off, kind, add, sym), addr in zip(fn[0].rela(fn[2]), FIELDS, strict=True):
        name = stable(sym[0])
        edge = dict(offset=off, destination=addr, symbol=name)
        require(add == -4, 'addend')
        if addr in (GROW, DIGITS):
            marker = 'do_reserve_and_handle' if addr == GROW else 'u64$GT$5write'
            child = witness(im, units, addr, units.func(fn[0], sym))
            require(kind == 4 and marker in name and child['comparison']['relocation_qualified']
                    and helpers.setdefault(addr, child) == child, 'helper')
        elif addr == COPY:
            require(kind == 9 and name == im.imports[addr] == 'memcpy', 'memcpy')
        elif addr == 0x64df730:
            require(kind == 9 and '5panic' in name and im.relative()[addr] == 0x1680e60, 'panic')
        else:
            require(kind == (9 if addr in (ESC, HEX) else 2), 'data field')
            edge.update(verify_data(im, units, fn[0], sym, addr))
        bindings.append(edge)
    numeric = []
    for (off, kind, add, sym), addr in zip(integer[0].rela(integer[2]), NUM_FIELDS, strict=True):
        marker = 'finish_grow' if addr == FINISH else 'do_reserve_and_handle'
        child = witness(im, units, addr, units.func(integer[0], sym))
        name = stable(sym[0])
        require(kind == 4 and add == -4 and marker in name and child['comparison']['relocation_qualified']
                and helpers.setdefault(addr, child) == child, 'integer helper')
        numeric.append(dict(offset=off, destination=addr, symbol=name))
    other = Driver(work/'joint')
    alt_integer = witness(im, other, UINT, other.child(other.writer(), 403, 'write_uint'))
    require(alt_integer['source_size'] == 1980 and alt_integer['comparison'] is None, 'adapter control')
    control = Driver(work/'scalar')
    alt = control.child(control.writer(), 531, 'AlertConfig')
    negative = witness(im, control, MEMBER, control.child(alt, 103, 'serialize_entry'))
    require(negative['source_size'] == 1618 and negative['comparison'] is None, 'control')
    return dict(target_sha256=SHA256, writer=writer, chain=rows,
                bindings=bindings, numeric=numeric, helpers=list(helpers.values()), scalar=negative, alternate=alt_integer)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.first.samefile(args.second), 'distinct builds')
    im = image()
    require(sha(im.blob) == SHA256, 'node #115')
    check_writer(im)
    frames = {r['start']: r for r in eh_frame_records(im.blob, sections(im.blob))[1]}
    result = run(im, frames, args.first)
    require(result == run(im, frames, args.second), 'rebuild drift')
    raw = json.dumps(result, sort_keys=True, indent=2)+'\n'
    path = HERE/'member.json'
    if args.write:
        path.write_text(raw)
    require(path.read_text() == raw, 'member replay')
    print(HERE.name, SHA256, 'two member builds equal')
    for r in [result['writer'], *result['chain'], *result['helpers'], result['scalar'], result['alternate']]:
        c = r['comparison'] or {}
        print(hex(r['start']), r['source_size'], 'vs', r['end']-r['start'], 'raw', c.get('raw_equal_bytes'),
              'outside fields', c.get('equal_non_relocation_bytes'), '/', c.get('non_relocation_bytes'))
    print('3725 one-byte flips rejected. No additional registration.')
