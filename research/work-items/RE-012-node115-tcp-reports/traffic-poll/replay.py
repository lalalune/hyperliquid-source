"""Compare the rebuilt traffic reporter poll with #115 0x4781880 (static only).

Usage: python3 -B replay.py TARGET_DIR [TARGET_DIR...]
Each TARGET_DIR is a CARGO_TARGET_DIR that built this packet's workspace.
"""
import difflib
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_lsda_call_site as lsda

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x4781880, 0x4781f09
TARGET_BODY = '23726ff890b302f5b07025cbf9f9f4fd4353a5960e95cb5b58e9fec49486c4b3'
PRIOR = (HERE.parent / 'rebuilt.hex', 722, 587,
         '7a40cbf2a9626d316c15766ba50d6f5812f7ea849a97e129a2954d06620cc610')
SYMBOL = 'model7traffic28'
EXPECT = {
    0x64e13a0: 'GOT start', 0x64e0858: 'GOT drive', 0x64df4a0: 'GOT _rjem_sdallocx',
    0x64e01f8: 'RawMutex9lock_slow', 0x64e0f38: 'RawMutex11unlock_slow',
    0x64df9f0: 'once5futex', 0x64df4c0: 'panic_in_cleanup', 0x64df6b8: 'panic_fmt',
    0x64e1360: 'async_fn_resumed_panic', 0x64e1368: 'panic_const_async_fn_resumed',
    0x64e13a8: 'TryFromFloatSecsError', 0x476f920: 'model7consume',
    0x4780ef0: 'model13release_timer', 0x4780d00: 'model12close_writer',
    0x477d440: 'from_i', 0x4768f00: 'insertion_sort_shift_left',
    0x64eb178: 'GOT _ZN4core5slice4sort6stable14driftsort_main', 0x64fdc20: 'model7TRAFFIC',
    0x64fdc58: 'model7TRAFFIC', 0x63f0a50: 'PLT',
}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def text_bytes(data, va, size):
    for s in lsda.parse_sections(data):
        if s['name'] == '.text' and s['va'] <= va and va + size <= s['va'] + s['size']:
            off = s['offset'] + va - s['va']
            return data[off:off + size]
    raise ValueError('address outside .text')


def normalize(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'^ *[0-9a-f]+:\t(.*)$', line)
        if not m:
            continue
        ins = re.sub(r' *<[^>]*>', '', m.group(1))
        ins = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', ins)
        ins = re.sub(r' *#.*', '', ins)
        ins = re.sub(r'^(call|jmp|j[a-z]+) +[0-9a-f]+$', r'\1 L', ins)
        out.append(re.sub(r' +', ' ', ins).strip())
    return out


def listing(path, start, end):
    cmd = ['objdump', '-d', '-Mintel', '--no-show-raw-insn',
           '--start-address=%#x' % start, '--stop-address=%#x' % end, str(path)]
    return normalize(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)


def raw_listing(blob):
    tmp = HERE / '.prior.bin'
    tmp.write_bytes(blob)
    try:
        cmd = ['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-Mintel',
               '--no-show-raw-insn', str(tmp)]
        return normalize(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
    finally:
        tmp.unlink()


def stackless(lines):
    return [re.sub(r'rsp\+0x[0-9a-f]+', 'rsp+N', x) for x in lines]


def changed(a, b):
    return sum(1 for d in difflib.ndiff(a, b) if d[:1] in '+-')


def sites(data, start):
    secs = {s['name']: s for s in lsda.parse_sections(data)}
    def blob(n):
        s = secs[n]
        return data[s['offset']:s['offset'] + s['size']], s['va']
    eh, ehva = blob('.eh_frame')
    gx, gva = blob('.gcc_except_table')
    _, fdes = lsda.walk_eh_frame(eh, ehva)
    fde, = [f for f in fdes if f['entry'] == start]
    rows = []
    for s in lsda.decode_lsda(gx, fde['lsda']['value'], gva)['call_sites']:
        pad = int(s['landing_pad'], 16) if s['landing_pad'] else 0
        rows.append([s['start_offset'], s['byte_length'], pad, s['action']])
    return fde['range'], rows


def target():
    data = NODE.read_bytes()
    assert sha(data) == SHA
    body = text_bytes(data, START, END - START)
    assert sha(body) == TARGET_BODY
    size, rows = sites(data, START)
    assert size == END - START
    return body, listing(NODE, START, END), rows


def rebuilt(directory):
    exe = Path(directory) / 'release/traffic-poll'
    nm = subprocess.run(['nm', '-S', str(exe)], check=True, capture_output=True, text=True).stdout
    (addr, size, name), = [l.split()[0:1] + l.split()[1:2] + l.split()[3:4]
                           for l in nm.splitlines() if SYMBOL in l and ' t ' in l]
    addr, size = int(addr, 16), int(size, 16)
    data = exe.read_bytes()
    fde_size, rows = sites(data, addr)
    assert fde_size == size
    return text_bytes(data, addr, size), listing(exe, addr, addr + size), rows, name


def operands(path, va, n):
    """RIP-relative operands and calls or jumps leaving [va, va+n)."""
    cmd = ['objdump', '-d', '-Mintel', '--start-address=%#x' % va,
           '--stop-address=%#x' % (va + n), str(path)]
    rows = []
    for line in subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.splitlines():
        m = re.match(r'^ *([0-9a-f]+):\t([0-9a-f ]+?)\s*(?:\t(.*))?$', line)
        if not m:
            continue
        if m.group(3) is None:
            rows[-1][1] += len(m.group(2).split())
        else:
            rows.append([int(m.group(1), 16), len(m.group(2).split()), m.group(3)])
    out = []
    for at, size, ins in rows:
        r = re.search(r'\[rip\+0x[0-9a-f]+\].*# ([0-9a-f]+)', ins)
        c = re.match(r'^(call|jmp|j[a-z]+) +([0-9a-f]+)', ins)
        if r:
            dest, kind = int(r.group(1), 16), 'rip'
        elif c and not va <= int(c.group(2), 16) < va + n:
            dest, kind = int(c.group(2), 16), 'branch'
        else:
            continue
        out.append((at - va, size, dest, kind, ins.split()[0]))
    return out


def names(path):
    nm = subprocess.run(['nm', path], check=True, capture_output=True, text=True).stdout
    table = sorted((int(a, 16), n) for a, k, n in (l.split() for l in nm.splitlines() if len(l.split()) == 3))
    rel = subprocess.run(['readelf', '-rW', path], check=True, capture_output=True, text=True).stdout
    got = {}
    for l in rel.splitlines():
        p = l.split()
        if len(p) >= 4 and p[2] == 'R_X86_64_RELATIVE':
            got[int(p[0], 16)] = int(p[3], 16)
        elif len(p) >= 5 and p[2] == 'R_X86_64_GLOB_DAT':
            got[int(p[0], 16)] = p[4]
    secs = {x['name']: (x['va'], x['va'] + x['size'])
            for x in lsda.parse_sections(Path(path).read_bytes())}

    def inside(addr, sec):
        return sec in secs and secs[sec][0] <= addr < secs[sec][1]

    def name(addr):
        tag = ''
        for sec in ('.plt', '.plt.got', '.plt.sec'):
            if inside(addr, sec):
                return 'PLT ' + hex(addr)
        if addr in got and (inside(addr, '.got') or inside(addr, '.got.plt')):
            addr, tag = got[addr], 'GOT '
            if isinstance(addr, str):
                return tag + addr
        exact = [n for a, n in table if a == addr]
        if exact:
            return tag + exact[0]
        below = [(a, n) for a, n in table if a <= addr][-1:]
        return tag + ('%s+%#x' % (below[0][1], addr - below[0][0]) if below else hex(addr))
    return name


def place(body, rb, exe):
    """Place target operand fields into the rebuilt body and bind referents."""
    nm = subprocess.run(['nm', '-S', str(exe)], check=True, capture_output=True, text=True).stdout
    rva = int([l for l in nm.splitlines() if SYMBOL in l and ' t ' in l][0].split()[0], 16)
    t_ops, r_ops = operands(NODE, START, len(body)), operands(exe, rva, len(rb))
    assert [x[:2] + x[3:] for x in t_ops] == [x[:2] + x[3:] for x in r_ops]
    name = names(str(exe))
    placed, records, mask, forward, back = bytearray(rb), [], set(), {}, {}
    for (off, size, tdest, kind, op), (_, _, rdest, _, _) in zip(t_ops, r_ops):
        pos = [p for p in range(off + 1, off + size - 3)
               if int.from_bytes(rb[p:p + 4], 'little', signed=True) == rdest - (rva + off + size)
               and int.from_bytes(body[p:p + 4], 'little', signed=True) == tdest - (START + off + size)]
        assert len(pos) == 1, (hex(off), pos)
        p = pos[0]
        placed[p:p + 4] = body[p:p + 4]
        mask.update(range(p, p + 4))
        assert forward.setdefault(tdest, rdest) == rdest and back.setdefault(rdest, tdest) == tdest
        records.append(dict(offset=off, field=p, kind=kind, op=op, target=hex(tdest), rebuilt=name(rdest)))
    outside = [i for i in range(len(body)) if i not in mask and body[i] != rb[i]]
    assert not outside, outside[:8]
    assert bytes(placed) == body
    for r in records:
        want = EXPECT.get(int(r['target'], 16))
        assert want is None or want in r['rebuilt'], (r['target'], r['rebuilt'])
    assert {int(r['target'], 16) for r in records} >= set(EXPECT)
    for r in records:
        bad = bytearray(placed)
        bad[r['field']] ^= 1
        assert bytes(bad) != body
    print('placed %d/%d fields %d distinct referents %d raw-equal %d' % (
        len(body), len(body), len(records), len(forward), sum(x == y for x, y in zip(body, rb))))
    for r in records:
        print('  %#06x %-6s %-5s %s -> %s' % (r['offset'], r['kind'], r['op'], r['target'], r['rebuilt'][:110]))
    return bytes(placed), records


def main(dirs):
    body, tl, trows = target()
    prior = bytes.fromhex(PRIOR[0].read_text(encoding="utf-8"))[PRIOR[1]:PRIOR[1] + PRIOR[2]]
    assert sha(prior) == PRIOR[3]
    pl = raw_listing(prior)
    print('RE-012 #3911 traffic poll', SHA, sys.version.split()[0])
    print('target %#x size %d instructions %d call-sites %d' % (START, len(body), len(tl), len(trows)))
    print('prior rebuild size %d instructions %d changed-lines %d stackless %d' % (
        len(prior), len(pl), changed(tl, pl), changed(stackless(tl), stackless(pl))))
    results = []
    for d in dirs:
        rb, rl, rrows, name = rebuilt(d)
        prefix = next((i for i, (x, y) in enumerate(zip(body, rb)) if x != y), min(len(body), len(rb)))
        res = dict(size=len(rb), sha256=sha(rb), instructions=len(rl),
                   changed_lines=changed(tl, rl),
                   changed_lines_stackless=changed(stackless(tl), stackless(rl)),
                   same_mnemonics=[x.split()[0] for x in tl] == [x.split()[0] for x in rl],
                   equal_prefix_bytes=prefix, call_sites=len(rrows),
                   call_site_rows=rrows)
        print(d, 'size %d instructions %d changed-lines %d stackless %d same-mnemonics %s prefix %d call-sites %d' % (
            res['size'], res['instructions'], res['changed_lines'], res['changed_lines_stackless'],
            res['same_mnemonics'], prefix, len(rrows)))
        for line in difflib.unified_diff(stackless(tl), stackless(rl), 'target', 'rebuilt', n=0, lineterm=''):
            print('  ' + line)
        results.append((res, rb))
    assert all(r[0] == results[0][0] and r[1] == results[0][1] for r in results)
    res, rb = results[0]
    assert res['call_site_rows'] == trows
    print('LSDA call-site table equal: %d rows' % len(trows))
    exe = Path(dirs[0]) / "release/traffic-poll"
    placed, records = place(body, rb, exe)
    (HERE / 'rebuilt.hex').write_text(rb.hex() + '\n', encoding="utf-8")
    (HERE / 'placed.hex').write_text(placed.hex() + '\n', encoding="utf-8")
    (HERE / 'records.json').write_text(json.dumps(dict(
        target=SHA, start=START, end=END, target_body_sha256=TARGET_BODY,
        rebuilt_sha256=sha(rb), placed_sha256=sha(placed), fields=records), indent=1) + '\n', encoding="utf-8")
    (HERE / 'results.json').write_text(json.dumps(dict(
        target=SHA, start=START, end=END, target_body_sha256=TARGET_BODY,
        target_instructions=len(tl), target_call_site_rows=trows,
        prior=dict(size=len(prior), instructions=len(pl), changed_lines=changed(tl, pl),
                   changed_lines_stackless=changed(stackless(tl), stackless(pl))),
        rebuilt=res, builds=len(results)), indent=1) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main(sys.argv[1:])
