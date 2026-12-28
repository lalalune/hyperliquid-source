"""RE-011 #3922. Rebuild and compare exception metadata of nine named-argument readers."""
from pathlib import Path
from hashlib import sha256
import argparse
import json
import re
import sys

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u
from unwind_compare_115 import require

NUMBER = {0x1e64540, 0x1e94260, 0x1f92200}
HASH = {0x1e6e3c0, 0x1e74760, 0x1ec4460, 0x1f16510, 0x1f1ee60, 0x1f4cb80}
HERE = Path(__file__).resolve().parent


def digest(b):
    return sha256(b).hexdigest()


def builds(folder, starts):
    found = {}
    for path in folder.glob('json_struct_readers-*.rcgu.o'):
        if 'no-opt' in path.name:
            continue
        data = path.read_bytes()
        if b'ParamsObject' not in data:
            continue
        obj = u.Object(data)
        for names, section, offset, size in obj.functions():
            for name in names:
                m = re.search(r'10serde_json2de.*18deserialize_struct.*at_([a-f0-9]{7})1__.*ParamsObject', name)
                if not m or int(m[1],16) not in starts:
                    continue
                start = int(m[1],16)
                require(start not in found, 'ambiguous object symbol')
                found[start] = (name, *obj.body(section, offset, size), obj.frame(section, offset))
    require(set(found) == starts, f'incomplete build {folder}: {list(map(hex, found))}')
    return found


def registry():
    result = {}
    for shard in ['fp-foundation', 'fp-evm-rpc']:
        rows = json.loads((ROOT / f'research/byte-windows/{shard}.json').read_bytes())['windows']
        for w in rows:
            if w['start'] in HASH | NUMBER:
                require(w['component'] == 'evm-rpc' and w['target'] == 'node115', 'owner')
                require(w['start'] not in result, 'overlap')
                result[w['start']] = w
    require(set(result) == HASH | NUMBER, 'missing registration')
    return result


def cleanup(target, start, ins, pad):
    # Follow the straight-line landing pads and their shared tails up to the first call.
    at = pad
    seen = set()
    while at in ins and at not in seen:
        seen.add(at)
        i = ins[at]
        if i.mnemonic == "call":
            arg = i.operands[0]
            if arg.type == X86_OP_IMM:
                return at, start + arg.imm
            require(arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP, 'indirect cleanup')
            slot = start + at + i.size + arg.mem.disp
            return at, int(target.slots[slot],16)
        if i.mnemonic == "jmp":
            require(i.operands[0].type == X86_OP_IMM, 'jump')
            at = i.operands[0].imm
        else:
            require(i.mnemonic in ('mov','movzx','xor','lea'), i.mnemonic)
            at += i.size
    raise ValueError("unterminated landing pad")


def examine(target, start, window, build):
    symbol, body, fields, have = build
    want = target.frame(start)
    data = target.body(start, want['range'])
    source = window['source']
    lo = source['offset']
    prior = (ROOT / source['path']).read_bytes()[lo:lo+len(data)]
    require(window['end'] == start + len(data) and digest(data) == window['target_body_sha256'], 'FDE')
    require(body == prior and digest(body) == source['body_sha256'], 'registered Rust bytes')
    require(u.same_code(body, fields, data), 'body drift')
    require(not u.differences(have, want) and have['sites'] == want['sites'] and
            have['filters'] == want['filters'], 'unwind mismatch')
    require(want['personality'] == 'rust_eh_personality', 'personality')
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(data, 0)}
    require(sum(i.size for i in ins.values()) == len(data), 'decode')
    ranges = []
    for at, length, pad, action in want['sites']:
        require(at in ins and at+length in set(ins) | {len(data)}, 'bad protected range')
        require(not pad or pad in ins, 'bad landing pad')
        calls = [i.address for i in ins.values() if i.mnemonic == 'call' and at <= i.address < at+length]
        ranges.append(dict(start=at, length=length, pad=pad, action=action, calls=calls))
    drop = {0x1e64540:0x1da7730, 0x1e94260:0x1da81a0, 0x1f92200:0x1da81a0,
            0x1f1ee60:0x1d92520}.get(start, 0x1d92f80)
    cleanup_calls = set()
    for row in ranges:
        if row['pad']:
            site, dest = cleanup(target, start, ins, row['pad'])
            row.update(cleanup_call=site, destination=dest)
            if row['action']:
                require(row['action'] == 1 and want['filters'][1] == (-1,) and dest == 0x1680cab, 'panic')
                cleanup_calls.update(row['calls'])
            else:
                require(dest in (drop, 0x635de30), f'unexpected cleanup {dest:#x}')
    drops = {r['cleanup_call'] for r in ranges if r.get('destination') == drop}
    require(len(drops) == 4 and drops == cleanup_calls, 'protected drop calls')
    require(sum(r.get('destination') == 0x635de30 for r in ranges) == 2, 'free paths')
    for key in u.FIELDS:
        val = have[key]
        if isinstance(val, bytes):
            corrupt = val[:-1] + bytes([val[-1]^1])
        elif key == 'types':
            corrupt = ('wrong',)
        elif key == 'range':
            corrupt = val-1
        else:
            corrupt = 'wrong'
        require(u.differences(dict(have, **{key:corrupt}), want) == [key], 'negative control')
    require(not u.same_code(body[:-1], fields, data), 'truncated code')
    print(hex(start), len(body), hex(want['lsda_va']), len(ranges),
          sum(bool(r['pad']) for r in ranges), 'equal controls=7/7')
    return dict(start=start, symbol=symbol, source_sha256=digest(body), target_sha256=digest(data),
                fde=want['fde'], cie_va=want['cie_va'], lsda_va=want['lsda_va'],
                common={k:have[k].hex() if isinstance(have[k], bytes) else have[k] for k in u.FIELDS},
                filters=want['filters'], sites=ranges)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', type=Path, nargs=4, help='two named build directories then two hash builds')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    require(len({d.resolve() for d in args.dirs}) == 4, 'separate directories')
    target = u.load_target()
    rows = registry()
    one, two = (builds(args.dirs[i] / 'objects', NUMBER) |
                builds(args.dirs[i+2] / 'release/deps', HASH) for i in range(2))
    require(one == two, 'two-build drift')
    print(u.SHA256, 'VA size LSDA sites nonzero-pads')
    items = [examine(target,a,rows[a],one[a]) for a in sorted(one)]
    blob = json.dumps(dict(target_sha256=u.SHA256, records=items), indent=2) + '\n'
    result = HERE / 'frames.json'
    if args.write:
        result.write_text(blob, encoding="utf-8")
    require(result.read_text(encoding="utf-8") == blob, 'record drift')
    print('bytes', sum(i['common']['range'] for i in items), 'sites', sum(len(i['sites']) for i in items))


if __name__ == '__main__':
    main()
