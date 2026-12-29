"""RE-010 #3924. Rebuild the three remaining #115 router exception records."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind
from unwind_compare_115 import require

GUARD = ITEMS / 'RE-010-node115-router-mode-guard'
ELAPSED = ITEMS / 'RE-010-node115-dispatch-switches/unwind/elapsed.rs'
OUTER = ITEMS / 'RE-010-node115-timed-recording-routers-and-admission'
INNER = ITEMS / 'RE-010-node115-timed-router-second-instance'
# Entry, caller's E8, jump table, protected start, cleanup pad, terminate pad.
ROUTERS = (
    (0x54a2f90, 0x56052ea, 0x92671c, 2482, 2639, 2658),
    (0x54a3a00, 0x56092d9, 0x92688c, 2482, 2639, 2658),
    (0x55faa80, 0x551d1e4, 0x927c78, 3770, 4270, 4291),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(text, old, new):
    require(text.count(old) == 1, 'router source changed: ' + old)
    return text.replace(old, new)


def sources(guard, checked):
    """Combine the existing arm 28, arm 63 and second-layout source forms."""
    base = guard['BASE']
    roots = (base / 'roots.rs').read_text(encoding="utf-8")
    roots = replace_once(roots, '28 spot_user(arg0: u32),', '28 spot_user(arg0: &u32),')
    roots = replace_once(roots, '0xb9a - 0x6c', '0xb9a + 0xb70 - 0x6c')
    dispatch = replace_once(guard['source'](),
                            '28 SpotUser(u32) => spot_user(arg0: u32) |v| (*v),',
                            '28 SpotUser(u32) => spot_user(arg0: &u32) |v| (v),')
    if checked:
        start = roots.index('#[inline(never)]\nfn elapsed(')
        end = roots.index('impl<const T: bool> Timing', start)
        roots = roots[:start] + ELAPSED.read_text(encoding="utf-8") + roots[end:]
    return {'roots.rs': roots, 'dispatch_aligned.rs': dispatch, 'slots.rs': (base / 'slots.rs').read_text(encoding="utf-8")}


def build(guard, checked, no_redzone):
    src = sources(guard, checked)
    rust = ['rustc', '+1.95.0', *guard['d'].FLAGS]
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as out:
        for name, text in src.items():
            (Path(out) / name).write_text(text, encoding="utf-8")
        subprocess.run([*rust, '--crate-type=rlib', 'slots.rs', '-o', 'libslots.rlib'], cwd=out, check=True)
        flags = ['-Cno-redzone=yes'] if no_redzone else []
        subprocess.run([*rust, *flags, '--extern', 'slots=libslots.rlib', 'roots.rs',
                        '--crate-type=bin', '--emit=obj', '-o', 'roots.o'], cwd=out, check=True)
        return (Path(out) / 'roots.o').read_bytes()


def references():
    outer = json.loads((OUTER / 'records.json').read_text(encoding="utf-8"))
    inner = json.loads((INNER / 'window.json').read_text(encoding="utf-8"))
    require(outer['target_sha256'] == inner['target_sha256'] == unwind.SHA256, 'prior target')
    return {row['start']: row for row in [*outer['records'][:2], inner]}


def number(n):
    return int(n, 0) if isinstance(n, str) else n


def check_text(body, target, start, refs, pinned):
    """Bind the current object's complete RELA list to the prior per-copy targets."""
    require(len(body) == len(target) == pinned['end'] - start, 'body extent')
    require(len(refs) == len(pinned['relocations']), 'field count')
    placed = bytearray(body)
    end = 0
    for ref, old in zip(refs, pinned['relocations'], strict=True):
        for key in ('offset', 'kind', 'addend', 'width'):
            require(ref[key] == old[key], 'field ' + key)
        if 'binding' in old:
            require(ref['method'] == old['binding'], 'inner binding')
        else:
            require(ref['symbol'] == old['symbol'], 'outer binding')
        off = ref['offset']
        require(ref['width'] == 4 and ref['addend'] == -4 and end <= off and body[off:off+4] == bytes(4),
                'nonzero or overlapping operand')
        end = off + 4
        dest = number(old['target_va'])
        struct.pack_into('<i', placed, off, dest + ref['addend'] - (start + off))
    require(placed == target, 'placed text')
    require(digest(body) == pinned['source_body_sha256'], 'source hash')
    require(digest(target) == pinned['target_body_sha256'], 'target hash')


def relative_call(body, start, at):
    require(body[at:at+1] == b'\xe8', 'direct call')
    return start + at + 5 + struct.unpack_from('<i', body, at+1)[0]


def check_sites(frame, body, start, begin, pad, terminate, refs):
    def site(name):
        (off,) = [r['offset']-1 for r in refs if r['method'] == name]
        return off

    clocks = [r['offset']-1 for r in refs if r['method'] == 'clock']
    first, last = clocks
    sub, drop, resume = site('elapsed'), site('drop_in_place'), site('_Unwind_Resume')
    for at, va in ((first, 0x5c842e0), (last, 0x5c842e0), (sub, 0x5c84210),
                   (drop, 0x5620aa0), (resume, 0x63f0a50)):
        require(relative_call(body, start, at) == va, 'clock or cleanup edge')
    require(first < begin <= last < sub < pad <= drop < resume < terminate, 'call order')
    require(body[terminate:terminate+2] == b'\xff\x15' and
            start + terminate + 6 + struct.unpack_from('<i', body, terminate+2)[0] == 0x64df4c0,
            'panic_in_cleanup slot')
    rows = [r for r in frame['sites'] if r[2]]
    require(rows == [(begin, sub+5-begin, pad, 0), (pad+3, drop+5-pad-3, terminate, 1)],
            'protected ranges and landing pads')
    require(frame['filters'] == {1: (-1,)} and frame['types'] == (), 'termination filter')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    count = decoded = 0
    for ins in decoder.disasm(body, 0):
        decoded += ins.size
        if ins.mnemonic == 'call':
            count += 1
            actual = [landing for lo, size, landing, _ in frame['sites']
                      if lo <= ins.address and ins.address + ins.size <= lo + size]
            expected = pad if ins.address in (last, sub) else terminate if ins.address == drop else 0
            require(actual == [expected], f'call coverage at +{ins.address:#x}')
    require(decoded == len(body), 'incomplete instruction decode')
    return dict(calls_checked=count, first_clock=first, end_clock=last, subtraction=sub, drop=drop, resume=resume,
                terminate=terminate)


def frame_for(obj, symbol, body):
    (_, sec, pos, n), = [row for row in obj.functions() if symbol in row[0]]
    require(pos == 0 and obj.section(sec) == body and n == len(body), 'object section')
    frame = obj.frame(sec, pos)
    require(frame is not None and frame['range'] == n, 'object FDE')
    return frame


def encode(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def check_frame(frame, target):
    require(not unwind.differences(frame, target), 'unequal unwind record')


def changes(data):
    for at, b in enumerate(data):
        yield data[:at] + bytes([b ^ 1]) + data[at+1:]


def controls(frame, target):
    count = 0
    for key in ('cie', 'cfa', 'lsda'):
        for altered in changes(frame[key]):
            try:
                check_frame({**frame, key: altered}, target)
            except ValueError:
                count += 1
            else:
                raise ValueError('accepted mutation in ' + key)
    return count


def compare(image, compiled, pinned, spec):
    start, caller, table, begin, pad, terminate = spec
    require(relative_call(image.body(caller, 5), caller, 0) == start, 'caller')
    target = image.frame(start)
    slot = image.cies[target['cie_va']]['personality_slot']
    require(slot == 0x64efa28 and target['personality'] == 'rust_eh_personality', 'personality')
    require(image.slots.get(0x64df4c0) == '0x1680cab', 'cleanup slot destination')
    native = image.body(start, target['range'])
    name = 'timed' if start == 0x55faa80 else 'central'
    frames = []
    for parsed, obj in compiled:
        symbol, body, arms, refs = parsed.function(name)
        check_text(body, native, start, refs, pinned)
        at = image._offset('.rodata', table)
        offsets = struct.unpack_from('<92i', image.data, at)
        require([table+x-start for x in offsets] == arms, 'jump table landings')
        frames.append(frame_for(obj, symbol, body))
    old, checked, final = frames
    expect = ('call-site-ranges', 'equal') if name == 'timed' else ('cfa-and-table', 'padding')
    require((unwind.cause(old, target), unwind.cause(checked, target)) == expect, 'baseline results')
    require(old['sites'][1] == (begin, 10, pad, 0), 'baseline protection')
    check_frame(final, target)
    # Include the alignment bytes beyond the end of the null-terminated filter list.
    section = parsed.data['.gcc_except_table.' + symbol]
    lsda = image._offset('.gcc_except_table', target['lsda_va'])
    require(section == target['lsda'] + bytes(3) == image.data[lsda:lsda+len(section)], 'LSDA padding')
    calls = check_sites(target, native, start, begin, pad, terminate, refs)
    n = controls(final, target)
    raw = sum(x == y for x, y in zip(body, native, strict=True))
    print(f'{start:#x} {raw}/{len(body)} raw, {len(refs)} fields, 92 landings, '
          f'{expect[0]} -> {expect[1]} -> equal, {n} mutations rejected')
    return dict(start=start, caller=caller, table=table, size=len(body), calls=calls, symbol=symbol,
                raw_equal=raw, fields=len(refs), source_sha256=digest(body), target_sha256=digest(native),
                original_tail=native[pad:].hex(), lsda_section=section.hex(),
                baseline=encode(old), checked=encode(checked), compiled_frame=encode(final),
                target_frame=encode(target), mutations_rejected=n)


def run():
    image = unwind.load_target()
    guard = runpy.run_path(str(GUARD / 'verify.py'))
    d = guard['d']
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines()
    require('release: 1.95.0' in version and 'LLVM version: 22.1.2' in version, 'compiler')
    (ROOT / 'work').mkdir(exist_ok=True)
    objects = [build(guard, False, False), build(guard, True, False), build(guard, True, True)]
    require(objects[-1] == build(guard, True, True), 'non-repeatable object')
    compiled = [(d.Object(data), unwind.Object(data)) for data in objects]
    prior = references()
    print('node #115', unwind.SHA256, version[0])
    rows = [compare(image, compiled, prior[spec[0]], spec) for spec in ROUTERS]
    return dict(target_sha256=unwind.SHA256, compiler=version, flags=d.FLAGS,
                final_root_flag='-Cno-redzone=yes', objects_sha256=[digest(o) for o in objects],
                inputs={f: digest(text.encode()) for f, text in sources(guard, True).items()}, rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = json.dumps(run(), indent=2, sort_keys=True) + '\n'
    path = HERE / 'frames.json'
    if args.write:
        path.write_text(result, encoding="utf-8")
    else:
        require(path.read_text(encoding="utf-8") == result, 'frames.json drift')
