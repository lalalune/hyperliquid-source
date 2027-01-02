#!/usr/bin/env python3
"""RE-002 #11364: the 13 node #115 windows whose exception table differed only in call-site ranges.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py             re-derive from the node the call-site rows of the 13 windows, the call that decides
                        the differing row, and the facts about its callee; compare with records.json
  verify.py --rebuild   also compile the settled windows twice (callee may unwind / callee inferred nounwind)
                        with rustc 1.95.0 and compare their unwind records with tools/unwind_compare_115.py

The node is parsed, never executed. The harness crates are compiled, never linked or run.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

UNWIND_RESUME = 0x63f0a50
SDALLOCX_SLOT = 0x64df4a0          # GOT slot of jemalloc sdallocx (RE-011-i3917-bridge-fde-wave4 witnesses)
TRIPLE = 'x86_64-unknown-linux-gnu'
FLAGS = '-C save-temps --cap-lints allow -C linker=/usr/bin/true'      # as RE-002-node115-unwind-comparison/compare.py
AT16 = {'CARGO_PROFILE_RELEASE_OPT_LEVEL': '3', 'CARGO_PROFILE_RELEASE_LTO': 'thin',
        'CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '16'}
BRANCH = '    if black_box(false) {\n        panic!();\n    }\n'

# Settled windows: the build that gives the node's record, and the one-branch edit that decides it.
# 'committed' says which side of the edit the repository holds.
BUILDS = [
    {'name': 'risk-spot-keyed-refresh', 'crate': 'src/node115-risk-spot-keyed-refresh', 'at16': False,
     'symbol': r'_ZN5recon18spot_keyed_refresh17h[0-9a-f]{16}E', 'windows': [0x3bfa110],
     'file': 'main.rs', 'committed': 'new',
     'old': '    black_box((map, key));\n    black_box(SmallMap::Small(VecDeque::new()))\n'},
    {'name': 'bridge-vote-wrappers', 'crate': 'research/work-items/RE-011-i3917-bridge-fde-wave4/bridge_w4_harness',
     'at16': True, 'package_dir': 'main_stub',
     'symbol': r'_ZN4w4_a1[34]wrap_vote_(?:bool|val)17h[0-9a-f]{16}E', 'windows': [0x3f0e920, 0x3f0eb10],
     'file': 'main_stub/src/bin/w4_a.rs', 'committed': 'old',
     'old': ['    black_box((t, k, v, validator, validators));\n    None\n',
             '    black_box((t, k, v, validator, validators, extra));\n    None\n']},
    {'name': 'wallet-loader', 'crate': 'research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave4/harness',
     'at16': True, 'symbol': r'_ZN26node_runtime_wave4_harness11load_wallet17h[0-9a-f]{16}E', 'windows': [0x564a410],
     'file': 'src/main.rs', 'committed': 'old',
     'old': ['    black_box(b);\n    black_box(Err(EcdsaErr(None)))\n']},
]
SYMBOL_WINDOW = {'wrap_vote_bool': 0x3f0e920, 'wrap_vote_val': 0x3f0eb10}


def require(ok, what):
    if not ok:
        raise SystemExit(f'FAIL: {what}')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instructions(target, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return list(md.disasm(target.body(start, end - start), start))


def control_target(target, insn):
    """('direct', address) | ('got', slot, resolved) | ('indirect', operand) for a call or jmp."""
    op = insn.operands[0]
    if op.type == capstone.x86.X86_OP_IMM:
        return 'direct', op.imm, None
    if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
        slot = insn.address + insn.size + op.mem.disp
        name = target.slots.get(slot)
        return 'got', slot, int(name, 16) if name and name.startswith('0x') else name
    return 'indirect', insn.op_str, None


def targets(target, insns):
    """Callee of every call and indirect jump, as text: '0x..' direct, 'got 0x..' through a GOT slot (also through a
    register loaded from one slot in this function, 'via reg'), or 'indirect ...'."""
    loads = {}
    for i in insns:
        if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == capstone.x86.X86_OP_REG:
            src = i.operands[1]
            if src.type == capstone.x86.X86_OP_MEM and src.mem.base == capstone.x86.X86_REG_RIP:
                loads.setdefault(i.reg_name(i.operands[0].reg), set()).add(i.address + i.size + src.mem.disp)
    out = {}
    for i in insns:
        if i.mnemonic == 'call' or (i.mnemonic == 'jmp' and i.operands[0].type != capstone.x86.X86_OP_IMM):
            kind, where, _ = control_target(target, i)
            if kind == 'indirect' and len(loads.get(where, ())) == 1:
                out[i.address] = f'got {min(loads[where]):#x} via {where}'
            elif kind == 'got':
                out[i.address] = f'got {where:#x}'
            elif kind == 'direct':
                out[i.address] = f'{where:#x}'
            else:
                out[i.address] = f'indirect {where}'
    return out


def is_sdallocx(name):
    return name.startswith(f'got {SDALLOCX_SLOT:#x}')


def callee_facts(target, address):
    """What the node shows about whether a function can unwind into its caller."""
    fde = target.fdes[address]
    frame = target.frame(address)
    insns = instructions(target, address, fde['end'])
    resume = [i.address for i in insns if i.mnemonic == 'call' and control_target(target, i)[:2] == ('direct', UNWIND_RESUME)]
    sites = frame['sites'] or []
    return {'start': address, 'size': fde['end'] - address, 'lsda': fde['lsda'] is not None,
            'rows_without_pad': sum(1 for s in sites if s[2] == 0), 'unwind_resume_calls': resume,
            'calls': sorted(set(targets(target, insns).values()))}


def call_sites(blob):
    """Call-site rows (start, length, landing pad, action) of an LSDA with uleb128 call-site encoding."""
    def uleb(at):
        value = shift = 0
        while True:
            value |= (blob[at] & 127) << shift
            at, shift = at + 1, shift + 7
            if not blob[at - 1] & 128:
                return value, at
    require(blob[0] == 0xff, 'LPStart omitted')
    at = 2
    if blob[1] != 0xff:
        _, at = uleb(2)
    require(blob[at] == 0x01, 'uleb128 call sites')
    length, at = uleb(at + 1)
    require(at + length <= len(blob), 'call-site table extends past LSDA')
    rows, end = [], at + length
    while at < end:
        row = []
        for _ in range(4):
            v, at = uleb(at)
            row.append(v)
        rows.append(row)
    require(at == end, 'call-site table length')
    return rows


def actions(start, insns, sites):
    """Per call instruction: the row the personality finds for its return address - 1, or None (terminate)."""
    out = {}
    for i in insns:
        if i.mnemonic == 'call':
            ip = i.address + i.size - 1 - start
            row = next((s for s in sites if s[0] <= ip < s[0] + s[1]), None)
            out[i.address - start] = None if row is None else (row[2], row[3])
    return out


def window_facts(target, record):
    start = int(record['start'], 16)
    fde = target.fdes[start]
    frame = target.frame(start)
    insns = instructions(target, start, fde['end'])
    names = targets(target, insns)
    out = {'start': record['start'], 'size': fde['end'] - start, 'node_sites': [list(s) for s in frame['sites']]}
    if record.get('compiled_lsda'):
        node, comp = actions(start, insns, frame['sites']), actions(start, insns, call_sites(bytes.fromhex(record['compiled_lsda'])))
        diff = [off for off in node if node[off] != comp[off]]
        out['calls_that_differ'] = [f'+{off:#x} {names[start + off]}' for off in diff]
    if record.get('deciding_offset') is None:
        return out
    by_address = {i.address: i for i in insns}
    at = start + record['deciding_offset']
    require(at in by_address, f'{start:#x}+{record["deciding_offset"]:#x} is not an instruction')
    insn = by_address[at]
    require(insn.mnemonic in ('call', 'jmp'), f'{at:#x} is {insn.mnemonic}, not a call or tail jump')
    kind, where, resolved = control_target(target, insn)
    callee = where if kind == 'direct' else resolved
    covered = any(s[0] <= record['deciding_offset'] < s[0] + s[1] for s in frame['sites'])
    out['deciding'] = {'mnemonic': insn.mnemonic, 'kind': kind, 'slot': f'{where:#x}' if kind == 'got' else None,
                       'callee': f'{callee:#x}' if isinstance(callee, int) else callee, 'in_node_table': covered}
    if isinstance(callee, int) and callee in target.fdes:
        f = callee_facts(target, callee)
        out['callee'] = {**f, 'start': f'{f["start"]:#x}',
                         'unwind_resume_calls': [f'{a:#x}' for a in f['unwind_resume_calls']]}
    return out


def static_check(target, doc):
    rows = doc['windows']
    require(len(rows) == 13 and len({r['start'] for r in rows}) == 13, '13 distinct windows')
    for record in rows:
        got = window_facts(target, record)
        for key in ('size', 'node_sites', 'deciding', 'callee', 'calls_that_differ'):
            require(got.get(key) == record.get(key), f'{record["start"]} {key}: node {got.get(key)} != record {record.get(key)}')
        kind = record['class']
        if kind in (1, 2):
            # A call that the node's table covers is one LLVM treated as able to unwind, and the reverse.
            require(got['deciding']['in_node_table'] == (kind == 1), f'{record["start"]} table coverage')
            callee = got['callee']
        if kind == 1:
            # The callee can let an unwind through: a call-site row without landing pad, _Unwind_Resume, or at
            # least a call to something other than sdallocx.
            require(callee['rows_without_pad'] or callee['unwind_resume_calls'] or
                    any(not is_sdallocx(c) for c in callee['calls']), f'{record["start"]} callee can unwind')
        elif kind == 2:
            # A tail call; the callee has no table and calls nothing but jemalloc sdallocx (declared nounwind).
            require(got['deciding']['mnemonic'] == 'jmp', f'{record["start"]} tail call')
            require(not callee['lsda'] and not callee['unwind_resume_calls'] and
                    all(is_sdallocx(c) for c in callee['calls']), f'{record["start"]} callee inferable nounwind')
        else:
            require(kind == 3 and record.get('deciding_offset') is None, f'{record["start"]} class')
        if 'calls_that_differ' in record:
            other = [c for c in record['calls_that_differ'] if not is_sdallocx(c.split(' ', 1)[1])]
            want = [f'+{record["deciding_offset"]:#x} {got["deciding"]["callee"]}'] if kind == 1 else []
            require(other == want, f'{record["start"]} calls that differ besides sdallocx: {other}')
        print(f'{record["start"]} {got["size"]:4d} B  class {kind}  differing calls: '
              f'{record.get("calls_that_differ", "(no compiled table here)")}  {record["status"]}')
    return len(rows)


def negative_controls(target, doc):
    rejected = 0
    record = next(r for r in doc['windows'] if r['start'] == '0x3bfa110')
    node_table = 'ffff011100d0010000d0010bc50200db0183010000'          # the node's own rows for 0x3bfa110
    for mutate in (lambda r: r.update(deciding_offset=r['deciding_offset'] + 1),        # not an instruction start
                   lambda r: r.update(node_sites=r['node_sites'][1:]),                 # drop the disputed row
                   lambda r: r['callee'].update(unwind_resume_calls=[]),               # deny the callee's resume
                   lambda r: r.update({'class': 2}),                                   # flip the classification
                   lambda r: r.update(compiled_lsda=node_table)):                      # claim the rebuild was equal
        bad = json.loads(json.dumps(record))
        mutate(bad)
        try:
            static_check(target, {'windows': [bad] + [r for r in doc['windows'] if r is not record]})
        except SystemExit:
            rejected += 1
    data = bytearray(target.data)
    lsda = target.fdes[0x3bfa110]['lsda']
    at = target._offset('.gcc_except_table', lsda) + 4                                 # first call-site length
    data[at] ^= 0x10
    flipped = uc.Image(bytes(data), uc.TARGET_NAMES)
    try:
        static_check(flipped, {'windows': [record] + [r for r in doc['windows'] if r is not record]})
    except SystemExit:
        rejected += 1
    require(rejected == 6, f'{rejected}/6 negative controls rejected')
    return rejected


def build(spec, out):
    crate = ROOT / spec['crate']
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, **(AT16 if spec['at16'] else {}))
    words = ['cargo', '+1.95.0', 'build', '-j16', '--release', '--offline', '--locked', '--target', TRIPLE]
    proc = subprocess.run(words, cwd=crate / spec.get('package_dir', '.'), env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f'{spec["name"]}: cargo failed\n{proc.stderr[-2000:]}')
    found = {}
    for obj in sorted((out / TRIPLE / 'release' / 'deps').glob('*.rcgu.o')):
        names = subprocess.run(['nm', str(obj)], capture_output=True, text=True).stdout
        for name in sorted(set(re.findall(spec['symbol'], names))):
            found.setdefault(name, obj)
    return found


def compare(spec, found):
    results = {}
    for name, obj in found.items():
        windows = spec['windows'] if len(spec['windows']) == 1 else \
            [SYMBOL_WINDOW[k] for k in SYMBOL_WINDOW if k in name]
        for window in windows:
            proc = subprocess.run([sys.executable, str(ROOT / 'tools/unwind_compare_115.py'), str(obj), name, f'{window:#x}'],
                                  cwd=ROOT, capture_output=True, text=True)
            lines = proc.stdout.splitlines()
            require(any(line == 'code outside relocation fields True' for line in lines), f'{window:#x}: code differs')
            results[f'{window:#x}'] = lines[-1].split()[-1]
    require(sorted(results) == sorted(f'{w:#x}' for w in spec['windows']), f'{spec["name"]}: windows {sorted(results)}')
    return results


def with_branch(spec, text):
    """Insert the may-unwind branch before the last line of each placeholder body."""
    for old in spec['old']:
        lines = old.splitlines(True)
        require(text.count(old) == 1, f'{spec["name"]}: edit site')
        text = text.replace(old, ''.join(lines[:-1]) + BRANCH + lines[-1])
    return text


def rebuild(doc):
    outcome = {}
    for spec in BUILDS:
        path = ROOT / spec['crate'] / spec['file']
        original = path.read_bytes()
        text = original.decode()
        if spec['committed'] == 'new':
            branched = text
            m = re.search(r'\n    // #115 0x3ceb880 can unwind.*?\n    if black_box\(false\) \{\n        panic!\("placeholder"\);\n    \}\n',
                          text, re.S)
            require(m, f'{spec["name"]}: committed may-unwind branch')
            plain = text[:m.start()] + '\n' + text[m.end():]
            require(spec['old'] in plain, f'{spec["name"]}: placeholder without the branch')
        else:
            plain, branched = text, with_branch(spec, text)
        rows = {}
        try:
            for label, source in (('callee may unwind', branched), ('callee inferred nounwind', plain)):
                path.write_text(source)
                found = build(spec, ROOT / 'work' / 'i11364-callsite' / f'{spec["name"]}-{label.split()[1]}')
                rows[label] = compare(spec, found)
        finally:
            path.write_bytes(original)
        require(sha(path) == hashlib.sha256(original).hexdigest(), f'{spec["name"]}: source restored')
        for window in spec['windows']:
            key = f'{window:#x}'
            may, nounwind = rows['callee may unwind'][key], rows['callee inferred nounwind'][key]
            print(f'{key}: callee may unwind -> {may}; callee inferred nounwind -> {nounwind}')
            require(may == 'equal' and nounwind == 'call-site-ranges', f'{key}: rebuild results')
            outcome[key] = (may, nounwind)
    return outcome


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()
    doc = json.loads((HERE / 'records.json').read_text())
    require(doc['target']['sha256'] == uc.SHA256, 'target digest')
    target = uc.load_target()
    n = static_check(target, doc)
    rejected = negative_controls(target, doc)
    settled = [r for r in doc['windows'] if r['status'].startswith('settled')]
    line = f'RE-002-i11364-callsite-windows: {n}/13 windows re-derived, {len(settled)} settled, {rejected}/6 negative controls rejected'
    if args.rebuild:
        outcome = rebuild(doc)
        require(len(outcome) == 4, 'four rebuilt windows')
        line += f', rebuild: {len(outcome)}/4 equal with the may-unwind callee, {len(outcome)}/4 call-site-ranges without'
    print(line)


if __name__ == '__main__':
    main()
