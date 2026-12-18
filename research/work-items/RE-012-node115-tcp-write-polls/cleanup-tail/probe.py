"""Build the cleanup-tail probe in four partitions and compare the join_context closure with #115 0x2951bf0.

Usage (repository root): python3 -B research/work-items/RE-012-node115-tcp-write-polls/cleanup-tail/probe.py
Writes cleanup-tail/probe.log. Builds go to work/ct-<config> and are removed afterwards.
Ad hoc: probe.py NAME:UNITS[:FEATURES] ... builds only those and does not write the log.
"""
import glob, importlib.util, os, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKET = HERE.parent
ROOT = PACKET.parents[2]
spec = importlib.util.spec_from_file_location('replay', PACKET / 'replay.py')
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

START, SIZE = 0x2951bf0, 1618
SYMBOL = r'^_ZN10rayon_core4join12join_context28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E(\.llvm\.\d+)?$'
LL_DROP = 'LinkedList$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'
DP_DROP = 'DrainProducer$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'
SITES = (('helper', 'bridge_producer_consumer6helper'), ('unwrap_failed', 'unwrap_failed'),
         ('sub_overflow', 'panic_const_sub_overflow'))
CONFIGS = [('cgu3', 3, []), ('cgu4-company', 4, ['--features', 'company']),
           ('cgu5-company', 5, ['--features', 'company']),
           ('cgu5-vecpad', 5, ['--features', 'company,vecpad'])]


def build(name, units, extra):
    target = ROOT / 'work' / ('ct-' + name)
    shutil.rmtree(target, ignore_errors=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='3',
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(PACKET / 'link.sh'))
    cmd = ['cargo', '+1.95.0', 'build', '--manifest-path', str(HERE / 'Cargo.toml'), '--offline', '--locked',
           '--release', '--target', 'x86_64-unknown-linux-gnu',
           '--config', 'profile.release.codegen-units=%d' % units] + extra
    subprocess.run(cmd, env=env, check=True, capture_output=True)
    return target


def closure(target):
    hits = []
    dp_units = set()
    for path in sorted(glob.glob(str(target / 'x86_64-unknown-linux-gnu/release/deps/recon-*.objs/*.o'))):
        elf = rp.Elf(Path(path).read_bytes())
        table = [i for i, s in enumerate(elf.sections) if s[1] == 2]
        if not table:
            continue
        syms = elf.symbols(table[0])
        for name, info, shndx, value, size in syms:
            if info & 0xf == 2 and re.match(SYMBOL, name) and size:
                hits.append((abs(size - SIZE), name, elf, syms, shndx, size, path))
            if info & 0xf == 2 and DP_DROP in name and size:
                dp_units.add(path)
    hits.sort(key=lambda h: h[0])
    _, name, elf, syms, shndx, size, unit = hits[0]
    body = elf.blob(shndx)[:size]
    relocs = []
    for i, s in enumerate(elf.sections):
        if s[1] == 4 and s[7] == shndx:
            for offset, info, addend in elf.rela(i):
                sym = syms[info >> 32]
                relocs.append((offset, info & 0xffffffff, sym[0] or elf.names[sym[2]], addend))
    gx = elf.blob(elf.index('.gcc_except_table.' + name))
    rows = [[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']]
            for r in rp.lsda.decode_lsda(gx, 0, 0)['call_sites']]
    # DrainProducer::drop is defined in the closure's own unit (pre-link inlinable) or elsewhere.
    dp = 'same unit' if unit in dp_units else ('other unit' if dp_units else 'not emitted')
    return dict(name=name, body=body, relocs=sorted(relocs), rows=rows, others=len(hits) - 1, dp=dp)


def trampolines(body, rows):
    """Landing pads whose first instruction is a 2-byte jmp rel8 to another block."""
    pads = sorted({int(r[2], 16) for r in rows if r[2] != '0x0'})
    return [p for p in pads if body[p] == 0xeb]


def site_pads(c):
    """Landing pad of each call to the second-half helper, unwrap_failed and sub-overflow panics."""
    out = []
    for key, label in SITES:
        pads = []
        for offset, kind, name, addend in c['relocs']:
            if label in name:
                row = [r for r in c['rows'] if r[0] <= offset - 1 < r[0] + r[1]]
                pads.append(row[0][2] if row else '-')
        out.append('%s %s' % (key, ','.join(pads)))
    return '; '.join(out)


def compare(image, tbody, trows, c):
    body = bytearray(c['body'])
    mask = set()
    for offset, kind, label, addend in c['relocs']:
        if kind == rp.GOTTPOFF:
            body[offset - 3:offset] = rp.relax_ie_to_le(body, offset)
            mask.update(range(offset - 3, offset))
        mask.update(range(offset, offset + 4))
    n = min(len(body), len(tbody))
    diffs = [i for i in range(n) if i not in mask and body[i] != tbody[i]]
    # Each call of LinkedList::drop: is it inside an LSDA row with a landing pad (an invoke)?
    covered = []
    for offset, kind, label, addend in c['relocs']:
        if LL_DROP in label:
            row = [r for r in c['rows'] if r[0] <= offset - 1 < r[0] + r[1]]
            covered.append('%#x:%s' % (offset - 1, 'invoke' if row and row[0][2] != '0x0' else 'call'))
    # The target has two 2-byte landing-pad trampolines (jmp +0x5b4) at +0x562 and +0x564 and 4 bytes less
    # alignment padding before the 16-byte aligned block at +0x610. Compare rebuilt [0,0x562) with target
    # [0,0x562), rebuilt [0x562,0x600) with target [0x566,0x604) and rebuilt [0x610,end) with target
    # [0x610,end). Branch displacements that cross the insertion still differ and are listed.
    def want(i):
        return tbody[i] if i < 0x562 or i >= 0x610 else tbody[i + 4]
    shifted = [i for i in range(n) if i not in mask and not 0x600 <= i < 0x610 and body[i] != want(i)]
    return diffs, covered, shifted


def main():
    configs = CONFIGS
    if sys.argv[1:]:  # ad hoc: NAME:UNITS[:FEATURES], log not written
        configs = [(a.split(':')[0], int(a.split(':')[1]),
                    ['--features', a.split(':')[2]] if a.count(':') > 1 else []) for a in sys.argv[1:]]
    image = rp.target_image()
    text = image['text']
    off = text[4] + START - text[3]
    tbody = image['elf'].data[off:off + SIZE]
    fde = image['starts'][START]
    trows = [[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']]
             for r in rp.lsda.decode_lsda(image['gxblob'], fde['lsda']['value'], image['gx'][3])['call_sites']]
    out = ['cleanup-tail probe: #115 %s join_context closure %#x (%d bytes, %d call-site rows)' % (
        rp.SHA, START, SIZE, len(trows))]
    out.append('target: flag tail %s; landing-pad trampolines at +0x562/+0x564 %s; jmp-rel8 landing pads %s' % (
        tbody[0x5af:0x5b2].hex(), tbody[0x562:0x566].hex(), ','.join(hex(p) for p in trampolines(tbody, trows))))
    for name, units, extra in configs:
        target = build(name, units, extra)
        c = closure(target)
        diffs, covered, shifted = compare(image, tbody, trows, c)
        same_rows = sum(a == b for a, b in zip(c['rows'], trows))
        out.append('%s: %s size %d/%d, call-site rows equal %d/%d (%d rows), unmasked byte differences %d '
                   '(first at %s); around the 4-byte trampoline insertion %d (%s); LinkedList::drop calls %s; '
                   'DrainProducer::drop %s; jmp-rel8 landing pads %s; site pads: %s' % (
                       name, c['name'][-28:], len(c['body']), SIZE, same_rows, len(trows), len(c['rows']),
                       len(diffs), hex(diffs[0]) if diffs else '-', len(shifted), ','.join(hex(i) for i in shifted[:100]),
                       ' '.join(covered), c['dp'], ','.join(hex(p) for p in trampolines(c['body'], c['rows'])),
                       site_pads(c)))
        shutil.rmtree(target, ignore_errors=True)
    out.append('rustc %s' % subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True).stdout.strip())
    if configs is CONFIGS:
        (HERE / 'probe.log').write_text('\n'.join(out) + '\n')
    print('\n'.join(out))


if __name__ == '__main__':
    main()
