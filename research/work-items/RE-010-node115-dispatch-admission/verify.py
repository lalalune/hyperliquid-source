#!/usr/bin/env python3
"""RE-010 admission. Static checks on the #115 ELF and independent ET_REL roots."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = HERE.parent
PREVIOUS = PACKETS / "RE-010-node115-action-dispatch-logic-byte-matches"
CLOSURE = PACKETS / "RE-010-node115-action-dispatch-closure"
sys.path[:0] = [str(ROOT / "tools"), str(PACKETS / "RE-002-node115-std-census")]
from bole_rate115 import load_image, SHA256
from byte_progress import compare
from census import object_functions
from elf_index import sections

HELPERS = (0x2a8ab70, 0x4717440, 0x3ed25b0, 0x2c202b0, 0x2c206b0)
ROOTS = {
    "hasher": {"hash_address": 0x4717440, "write": 0x45927a0},
    "typed": {"classify": 0x36c30f0, "batch_reduction_flag": 0x41d5cb0},
    "native": {"locate": 0x24cd450, "resolve": 0x2a8ab70,
               "pair": 0x3c48920, "check_frozen": 0x2c202b0},
    "ad_val_ref": {"get_index_of": 0x3ed25b0},
}
TABLES = {
    0x60a730: [0x2c20320, 0x2c20518, 0x2c20572, 0x2c20320, 0x2c20320],
    0x60a744: [0x2c2082b, 0x2c20806, 0x2c207a0, 0x2c208b3, 0x2c2081e],
    0x5ed0dc: [0x243d629, 0x243d638, 0x243d629, 0x243d6c0, 0x243d646],
    0x5fe5ac: [0x2948000 + offset for offset in (
        0x61, 0x61, 0x14a, 0x189, 0x1b, 0x163, 0x3e7, 0x11a, 0x38, 0x38,
        0x38, 0x1b, 0x31a, 0xf1, 0x1b, 0x143, 0x84, 0x1e7)],
}
EDGES = {
    0x64e7a78: 0x36c30f0, 0x64e8e28: 0x41d5cb0, 0x64e7a88: 0x3c48920,
    0x64e7a08: 0x3c49e70, 0x64e4ec8: 0x3c07600, 0x64e7a90: 0x4527670,
    0x64e7a98: 0x4200710, 0x64e7140: 0x4200a50, 0x64e5b38: 0x46aac00,
    0x64e50f8: 0x46dbba0, 0x64e5100: 0x446ad60, 0x64e6a68: 0x446af70,
    0x64e6c48: 0x434fae0, 0x64e5a60: 0x3c087b0,
}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def part(obj, row):
    return obj[row["offset"]:row["offset"] + row["size"]]


def string(pool, pos):
    return pool[pos:pool.index(b'\0', pos)].decode()


def symbols(obj, name):
    """Include the symbol or section referenced by each actual ELF relocation."""
    table = sections(obj)
    named = {s['name']: part(obj, s) for s in table}
    syms = []
    for off, _, _, n, _, _ in struct.iter_unpack("<IBBHQQ", named['.symtab']):
        syms.append(string(named['.strtab'], off) or (table[n]['name'] if n < len(table) else ''))
    rel = named.get('.rela.text.' + name, b'')
    return sorted((off, info & 0xffffffff, add, syms[info >> 32])
                  for off, info, add in struct.iter_unpack("<QQq", rel))


def build(tmp, probe):
    found = {}
    jump_offsets = []
    for crate, roots in ROOTS.items():
        if crate == 'ad_val_ref':
            paths = sorted((probe / 'release/deps').glob('ad_val_ref-*.ad_val_ref.*.rcgu.o'))
        else:
            paths = [tmp / (crate + ".o")]
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O",
                            "-Coverflow-checks=yes", "--emit=obj", "--crate-type=lib",
                            crate + ".rs", "-o", str(paths[0])], cwd=HERE, check=True)
        for path in paths:
            obj = path.read_bytes()
            for names, body, fields in object_functions(obj):
                for name, va in roots.items():
                    symbol = next((s for s in names if f"{len(name)}{name}17h" in s), None)
                    if not symbol:
                        continue
                    if name == 'get_index_of' and 'IndexMapCore' not in symbol:
                        continue
                    if name == "classify":
                        table = next(section for section in sections(obj)
                                     if section["name"] == ".rela.rodata." + symbol)
                        jumps = struct.iter_unpack("<QQq", part(obj, table))
                        symtab = next(s for s in sections(obj) if s['name'] == '.symtab')
                        syms = list(struct.iter_unpack('<IBBHQQ', part(obj, symtab)))
                        for pos, info, addend in jumps:
                            section_index = syms[info >> 32][3]
                            require(sections(obj)[section_index]["name"] == ".text." + symbol,
                                    "jump target section")
                            require(pos == 4 * len(jump_offsets) and info & 0xffffffff == 2,
                                    "classifier PC32 table")
                            jump_offsets.append(addend - pos)
                    rel = symbols(obj, symbol)
                    require(fields == [r[:3] for r in rel], name + ' ELF fields')
                    require(va not in found, name + ' duplicate')
                    found[va] = (name, body, symbol, rel)
    require(len(found) == sum(map(len, ROOTS.values())), "missing rebuild")
    return found, jump_offsets


def read(image, va, n):
    off = image.offset(va)
    require(image.offset(va + n - 1) == off + n - 1, "non-contiguous read")
    return image.blob[off:off + n]


def signed_target(va, target, pos):
    return va + pos + 4 + struct.unpack_from('<i', target, pos)[0]


def clone(ops):
    require(ops[14].mnemonic == "jne" and ops[18].mnemonic == "jmp" and
            int(ops[18].op_str, 16) == ops[63].address and
            ops[63].op_str == "xmmword ptr [rsp], xmm0" and
            ops[64].op_str == "rbp, qword ptr [r14 + 0xb78]", "override join")


def switch(raw, base, expected):
    require([base + n for n, in struct.iter_unpack('<i', raw)] == expected, hex(base))


def mutate(body, pos):
    return body[:pos] + bytes([body[pos] ^ 1]) + body[pos+1:]


def audit(image, roots, jump_offsets):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dyn = {}
    strings = part(image.blob, image.named[".dynstr"])
    syms = list(struct.iter_unpack("<IBBHQQ", part(image.blob, image.named[".dynsym"])))
    for va, info, addend in struct.iter_unpack('<QQq', part(image.blob, image.named[".rela.dyn"])):
        dyn[va] = hex(addend) if info == 8 else string(strings, syms[info >> 32][0])
    for slot, va in EDGES.items():
        require(dyn[slot] == hex(va), hex(slot))
        image.exact_fde(va)
    tag_rows = list(csv.DictReader((PACKETS / 'action-dispatch-tag-tables-115/arms.tsv')
                                   .read_text().splitlines(), delimiter='\t'))
    tables = dict(TABLES)
    for label, base in [('selector', 0x60a080), ('classifier', 0x79afb0)]:
        tables[base] = [int(r['table_target'], 16) for r in tag_rows if r['function'] == label]
        require(len(tables[base]) == 92, label)
    require([0x36c30f0 + n for n in jump_offsets] == tables[0x79afb0],
            "classifier jump table")
    controls = []

    def reject(name, fn):
        try:
            fn()
        except ValueError:
            controls.append(name)
            return
        raise ValueError("accepted corruption " + name)

    for base, destinations in tables.items():
        raw = read(image, base, 4 * len(destinations))
        switch(raw, base, destinations)
        reject(hex(base), lambda: switch(mutate(raw, 0), base, destinations))

    scope = json.loads((CLOSURE / 'records.json').read_bytes())
    old = json.loads((PREVIOUS / 'records.json').read_bytes())
    require(scope['target_binary']['sha256'] == old['target_binary']['sha256'] == SHA256, 'digest')
    bodies = (PREVIOUS / old['bodies_file']).read_bytes()
    require(digest(bodies) == old['bodies_sha256'], 'prior builds')
    windows = {w['router_index']: w for w in old['windows']}
    entries = scope['router_handler_fdes']
    require(len(windows) == 19 and [e["index"] for e in entries] == list(range(92)), 'scope')
    trace = ['arm\tstart\tend\tsha256\tprior_root_load\tprior_error\tclass_flag\tcalls_va_to_target']
    bindings = ['arm\tfield_va\tkind\tlinked_address\tdynamic_binding']
    prior = []
    for e in entries:
        i, va = e['index'], int(e['start'], 16)
        start, end = image.exact_fde(va)
        require(end - start == e['size'], 'boundary')
        body = read(image, va, end - va)
        ops = list(md.disasm(body, va))
        require(ops[-1].address + ops[-1].size == end, "partial decode")
        calls = []
        for n, op in enumerate(ops):
            if op.mnemonic != 'call':
                continue
            dest = op.op_str
            if 'rip' in dest:
                slot = signed_target(va, body, op.address + op.size - va - 4)
                dest = f'{slot:#x}/{dyn.get(slot, "?")}'
            calls.append((n, dest))
        direct = [x for _, x in calls]
        require(direct[:3] == list(map(hex, HELPERS[:3])), 'alias sequence')
        one, two = (direct.index(hex(a)) for a in HELPERS[3:])
        require(one < two and all(direct.count(hex(a)) == 1 for a in HELPERS), 'shared checks')
        flag = next(o for o in reversed(ops[:calls[two][0]]) if o.op_str.startswith(('r8d,', 'r8b', 'r8,')))
        r8 = {2: 'sete r8b', 12: 'movzx r8d, bpl', 14: 'sete r8b',
              36: 'movzx r8d, byte ptr [rsp + 0xf]', 52: 'movzx r8d, byte ptr [rsp + 0xf]'}
        expected_flag = 'mov r8d, 1' if i in (3, 4, 18, 35) else r8.get(i, 'xor r8d, r8d')
        require(f'{flag.mnemonic} {flag.op_str}' == expected_flag, f'flag at {i}')
        root = [o for o in ops if ' + 0xb78]' in o.op_str]
        err = [o for o in ops if o.op_str.endswith(', 0x120') and o.mnemonic == 'mov']
        expected = int(i not in (3, 4, 18, 35))
        require(len(root) == len(err) == expected, f'prior gate {i}')
        if e['is_prior_key_clone']:
            clone(ops)
            prior.append(i)
            reject(f'override {i}', lambda: clone(list(md.disasm(mutate(body, 0x42), va))))
        trace.append('\t'.join([str(i), hex(va), hex(end), digest(body),
                                *(hex(r[0].address) if r else '-' for r in (root, err)),
                                f'{flag.mnemonic} {flag.op_str}',
                                ' '.join(f'{ops[n].address:#x}>{dest}' for n, dest in calls)]))
        if i in windows:
            w = windows[i]
            a = w['body_offset']
            source = bodies[a:a+w['size']]
            result = compare(source, body, w['relocations'])
            require(int(w['start_va'], 16) == va and result['relocation_qualified'] and
                    result['raw_equal_bytes'] == w['raw_equal_bytes'], "previous window")
            destinations = set()
            for r in w['relocations']:
                off = r['offset']
                require(r['addend'] == -4 and r['kind'] in (2, 4, 9), 'previous relocation')
                dest = signed_target(va, body, off)
                destinations.add(dest)
                require(any(o.address + o.size == va + off + 4 and o.mnemonic in ('call', 'lea')
                            for o in ops), 'relocation field alignment')
                bindings.append(f"{i}\t{va+off:#x}\t{r['kind']}\t{dest:#x}\t{dyn.get(dest, '-')}")
            require(set(HELPERS) <= destinations, 'previous helper bindings')
    require(len(prior) == 10, 'clone count')
    # The central entries use a different shared builder gate from the
    # one reached by the separate 0x54a3a00 switch.
    account_calls = {
        0x2c14944: 0x2dbf9f0, 0x2c17624: 0x3c3b2b0, 0x2c17661: 0x3c3c260,
        0x2c041b0: 0x2bfb830, 0x2bfb874: 0x3c17fc0,
        0x2c0d57a: 0x3c193d0, 0x2c08a0d: 0x2c76380,
        0x2c1b715: 0x3c17590, 0x2c0b456: 0x421e240,
        0x2c0b493: 0x2c69040, 0x2c133b0: 0x2c69040,
        0x2c690f0: 0x3beb980, 0x2c69120: 0x3c1a510,
        0x421e274: 0x43099f0, 0x421e2b7: 0x5c457a0,
        0x421e3d4: 0x5c448a0, 0x4309a0f: 0x5c44210,
        0x4309a48: 0x16876b0, 0x4309b04: 0x5c43c60,
    }
    sites = ["va\tfile_offset\tbytes\tinstruction\tcallee"]
    for va, callee in account_calls.items():
        op = next(md.disasm(read(image, va, 6), va))
        require(op.mnemonic == "call", "account opcode")
        dest = signed_target(va, op.bytes, op.size-4)
        linked = dyn[dest] if 'rip' in op.op_str else hex(dest)
        require(linked == hex(callee), f"account callee {va:#x}")
        image.exact_fde(callee)
        sites.append(f"{va:#x}\t{image.offset(va):#x}\t{op.bytes.hex()}\tcall {op.op_str}\t{linked}")
    for start in (0x2c69040, 0x421e240, 0x43099f0, 0x2c202b0, 0x2c206b0, 0x4527670,
                  0x2a8ab70, 0x3c48920, 0x4200710, 0x46aac00, 0x2c36940, 0x2947ff0,
                  0x2c143d0, 0x2dbf9f0, 0x2c172e0):
        _, end = image.exact_fde(start)
        ops = list(md.disasm(read(image, start, end-start), start))
        require(ops[-1].address + ops[-1].size == end, "helper decode")
        for op in ops:
            if op.mnemonic in ('cmp', 'test', 'call', 'movabs') or 'word ptr [' in op.op_str and '], 0x' in op.op_str:
                va = op.address
                if va not in account_calls:
                    sites.append(f"{va:#x}\t{image.offset(va):#x}\t{op.bytes.hex()}\t{op.mnemonic} {op.op_str}\t-")

    result = []
    rebuilt = []
    for va, (name, source, symbol, fields) in sorted(roots.items()):
        start, end = image.exact_fde(va)
        target = read(image, va, end - va)
        same = len(target) == len(source)
        relocs = [dict(offset=o, width=4, kind=t, addend=a, symbol=s) for o, t, a, s in fields]
        row = dict(name=name, symbol=symbol, start=start, end=end, target_sha256=digest(target),
                   length=len(source), source_body_sha256=digest(source), relocations=relocs)
        rebuilt.append(source.hex())
        if same:
            check = compare(source, target, relocs)
            row['comparison'] = check
            if check['relocation_qualified']:
                for r in relocs:
                    require(r["addend"] == -4, "PC relative addend")
                    dest = signed_target(start, target, r['offset'])
                    r["destination"] = hex(dest)
                    if dest in dyn:
                        r["dynamic"] = dyn[dest]
                reject(name, lambda: require(compare(mutate(source, 0), target, relocs)
                                              ['relocation_qualified'], 'changed opcode'))
        else:
            row['comparison_mode'] = 'extent-mismatch'
        result.append(row)
    by_name = {r['name']: r for r in result}
    require('batch_reduction_flag' in by_name['classify']['relocations'][1]['symbol'],
            'classifier callee')
    require(by_name['write']['comparison']['raw_equal'], 'hasher write')
    for name, expected in {
        'hash_address': [0x45927a0], 'locate': [0x64dfb50] * 5,
        'get_index_of': [0x647a958, 0x64df520, 0x647a970, 0x64df520,
                         0x647a850, 0x64df620, 0x647a940, 0x64df520],
    }.items():
        require([r.get("destination") for r in by_name[name]['relocations']] ==
                list(map(hex, expected)), name + ' bindings')
    require(by_name['write']['symbol'] in by_name['hash_address']['relocations'][0]['symbol'],
            "hash call symbol")
    require(dyn[0x64dfb50] == 'memcmp', 'memcmp binding')
    rh = by_name['hash_address']
    off = rh['relocations'][0]['offset']
    altered = mutate(read(image, rh['start'], rh['end']-rh['start']), off)
    require(compare(roots[rh['start']][1], altered, rh['relocations'])['relocation_qualified'],
            'displacement control must survive the mask')
    reject("wrong hash call target", lambda: require(
        signed_target(rh['start'], altered, off) == 0x45927a0, "wrong destination"))
    summary = dict(target_sha256=SHA256, capstone=capstone.__version__, prior_key_clones=prior,
                   handlers=len(entries), previous_bindings=len(bindings)-1, controls=controls,
                   tables={hex(a): list(map(hex, rows)) for a, rows in tables.items()},
                   classifier_rust_offsets=jump_offsets,
                   got_slots={hex(a): dyn[a] for a in EDGES}, builds=result)
    return {"records.json": json.dumps(summary, indent=2, sort_keys=True) + "\n",
            "rebuilt.hex": "\n".join(rebuilt) + "\n",
            "sites.tsv": "\n".join(sites) + "\n",
            "calls.tsv": "\n".join(trace) + "\n",
            "bindings.tsv": "\n".join(bindings) + "\n"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', type=Path, nargs=2, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = load_image()
    require(args.probe[0].resolve() != args.probe[1].resolve(), "two build directories")
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        builds = []
        for n, probe in enumerate(args.probe):
            out = Path(tmp) / str(n)
            out.mkdir()
            builds.append(build(out, probe))
    require(builds[0] == builds[1], 'two-build mismatch')
    files = audit(image, *builds[0])
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_text(content)
        require(path.read_bytes() == content.encode(), name + " drift")
    record = json.loads(files["records.json"])
    print(SHA256, 'node #115')
    print("92 handler FDEs, 10 override joins,", record['previous_bindings'],
          "prior relocation fields,", len(record['controls']), "negative controls")
    for item in record["builds"]:
        print(item['name'], item['length'], "/", item['end'] - item['start'],
              "relocation qualified" if item.get('comparison', {}).get('relocation_qualified')
              else item.get('comparison_mode', 'different'))


if __name__ == '__main__':
    main()
