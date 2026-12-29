#!/usr/bin/env python3
"""Rebuild both vote functions, checking ELF fields and target destinations."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from verify import HERE, VOTES, SLOTS, ad, require, read

NAMES = {86: 'l1vote', 87: 'abcivote'}


def build(before=False):
    rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
    roots = {}
    with TemporaryDirectory() as tmp:
        for name in ('recovery.rs', 'vote.rs'):
            shutil.copyfile(HERE / name, Path(tmp) / name)
        if before:
            subprocess.run(['patch', '--silent', 'vote.rs', HERE / 'before.patch'],
                           cwd=tmp, check=True)
        subprocess.run(rust + ['--crate-type=lib', 'recovery.rs'], cwd=tmp, check=True)
        subprocess.run(rust + ['-Clto=thin', '-Ccodegen-units=16', '--emit=obj',
                               '--extern', 'recovery=librecovery.rlib', 'vote.rs'],
                       cwd=tmp, check=True)
        for path in Path(tmp).glob('vote.vote.*rcgu.o'):
            obj = path.read_bytes()
            for names, body, rels in ad.object_functions(obj):
                for arm, name in NAMES.items():
                    symbol = next((s for s in names if f'{len(name)}{name}17h' in s), None)
                    if not symbol:
                        continue
                    fields = ad.symbols(obj, symbol)
                    require(arm not in roots and rels == [r[:3] for r in fields], name)
                    roots[arm] = symbol, body, fields
    require(roots.keys() == NAMES.keys(), 'missing functions')
    return roots


def audit(image, roots, before):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    slot = 0x64e0ad8
    dyn = {va: add for va, info, add in struct.iter_unpack(
        '<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if info == 8}
    require(dyn[slot] == SLOTS[slot], 'recovery slot')
    builds, hexes, controls = [], [], []
    for arm, _, va, hasher, _, tracker in VOTES:
        symbol, body, fields = roots[arm]
        start, end = image.exact_fde(va)
        raw = read(image, start, end-start)
        require(start == va and len(body) == len(raw) == 526, 'boundary')
        calls = []
        for buf in (raw, body):
            ops = list(md.disasm(buf, start))
            require(sum(i.size for i in ops) == len(buf), 'complete decode')
            calls.append([o.address + o.size - start - 4 for o in ops if o.mnemonic == 'call'])
        require(calls == [[82, 99, 388]] * 2 and len(fields) == 3, 'calls')
        rel = []
        expected = [(82, 4, '4hash17h', hasher), (99, 9, '7recover17h', slot),
                    (388, 4, '7tracker17h', tracker)]
        for (off, kind, add, sym), (pos, typ, key, dest) in zip(fields, expected):
            require((off, kind, add) == (pos, typ, -4) and key in sym, sym)
            require(ad.signed_target(start, raw, off) == dest, hex(dest))
            actual = dyn[dest] if kind == 9 else dest
            require(image.exact_fde(actual)[0] == actual, 'call destination')
            rel.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=sym,
                            destination=hex(dest), linked=hex(actual)))
        result = ad.compare(body, raw, rel)
        diffs = result['non_relocation_difference_offsets']
        print(f'{arm} {start:#x}..{end:#x} {len(raw)} bytes, raw={result["raw_equal_bytes"]}, '
              f'fields={len(rel)}, residual={diffs}')
        require(result['relocation_qualified'] == (not before), 'qualification')
        if before:
            require(len(diffs) == 31, 'negative result')
        else:
            require(not ad.compare(ad.mutate(body, 0), raw, rel)['relocation_qualified'], 'opcode')
            controls.append(f'{arm} opcode')
            for off, _, _, dest in expected:
                changed = ad.mutate(raw, off)
                require(ad.compare(body, changed, rel)['relocation_qualified'] and
                        ad.signed_target(start, changed, off) != dest, 'masked field')
                controls.append(f'{arm} call +{off}')
        builds.append(dict(name=NAMES[arm], arm=arm, symbol=symbol, start=start, end=end,
                           length=len(raw), source_body_sha256=ad.digest(body),
                           target_sha256=ad.digest(raw), relocations=rel, comparison=result))
        hexes.append(body.hex())
    report = dict(sha256=ad.SHA256, builds=builds, controls=controls)
    return {('negative.json' if before else 'comparison.json'): json.dumps(report, indent=2) + '\n',
            ('negative.hex' if before else 'rebuilt.hex'): '\n'.join(hexes) + '\n'}


if __name__ == '__main__':
    image = ad.load_image()
    for before in (True, False):
        print('Earlier input constructor' if before else 'Final constructor, two fresh builds')
        roots = build(before)
        if not before:
            require(roots == build(), 'rebuild drift')
        for name, text in audit(image, roots, before).items():
            path = HERE / name
            if sys.argv[1:] == ['--write']:
                path.write_text(text, encoding="utf-8")
            require(path.read_bytes() == text.encode(), f'{name} drift')
