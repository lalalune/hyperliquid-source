"""RE-012 #3921. Run from repository root. Static ELF reads only."""
from pathlib import Path
import json
import struct
import subprocess
import sys

sys.path.insert(0, 'research/work-items/RE-007-i3916-info-vault-summaries-select')
import verify as elf

class Linked(elf.Target):
    def __init__(self, path):
        self.blob = path.read_bytes()
        self.secs = {s['name']: s for s in elf.sections(self.blob)}
        self.text = self.secs['.text']
        self._relative = self._fdes = None


def check(a, b):
    if a != b:
        raise ValueError((a, b))


def payload(image, addr, size):
    if size:
        return dict(message=image.load(addr, size).decode())
    path = image.pointer(addr)
    n, line, col = struct.unpack('<QII', image.load(addr + 8, 16))
    if not path or not 0 < n < 256:
        raise ValueError('invalid Location')
    return dict(path=image.load(path, n).decode(), size=n, line=line, column=col)


def compare(t, src, objs, symbols, start, key, n, fields):
    [(name, (body, rel))] = [(k, v) for k, v in objs.items()
                              if key in k and len(v[0]) == n]
    base, size = symbols[name]
    check((size, t.fde_extent(start)), (n, n))
    target, linked = t.read(start, n), src.read(base, n)
    mask = set()
    for r in rel:
        i = r['offset']
        check((r['width'], r['addend']), (4, -4))
        mask.update(range(i, i+4))
    for b in (target, linked):
        check([i for i in range(n) if i not in mask and body[i] != b[i]], [])
    check([r['offset'] for r in rel if r['kind'] == 2], list(fields))
    data = []
    for i, length in fields.items():
        pair = []
        for image, va, b in ((src, base, linked), (t, start, target)):
            check(b[i-3:i-1], b'\x48\x8d')
            dest = va + i + 4 + struct.unpack_from('<i', b, i)[0]
            if length:
                # mov esi, immediate on the corresponding assertion path
                pos = {747:732, 761:753, 783:794}[i]
                check(b[pos:pos+5], struct.pack('<BI', 0xbe, length))
            pair.append(dict(va=hex(dest), value=payload(image, dest, length),
                             relative_path_va=None if length else hex(image.pointer(dest))))
        check(pair[0]['value'], pair[1]['value'])
        data.append(dict(offset=i, linked=pair[0], target=pair[1]))
    return dict(start=hex(start), linked_start=hex(base), name=name, size=n,
                object_hex=body.hex(), target_hex=target.hex(), linked_hex=linked.hex(),
                raw_equal=sum(a == b for a,b in zip(body,target)),
                relocation_offsets=[r['offset'] for r in rel], data=data)


def run(root):
    binary = root/'release/recon'
    src, t = Linked(binary), elf.Target()
    syms = {}
    for row in subprocess.check_output(['nm','-S',binary], text=True).splitlines():
        parts = row.split()
        if len(parts)==4 and parts[2] in ('t','T'):
            syms[parts[3]] = int(parts[0],16), int(parts[1],16)
    objs = {}
    for p in sorted((root/'release/deps').glob('recon-*.vault_summaries_select-*.rcgu.o')):
        objs.update(elf.functions(p.read_bytes()))
    results = [compare(t,src,objs,syms,0x294ef80,'12VaultSummary',542,{486:0}),
               compare(t,src,objs,syms,0x245e760,'clone_subtreeAhj14_',968,
                       {740:0,747:48,761:32,768:0,783:32,790:0,828:0,861:0})]
    # Redirect a valid Location reference to another valid one in the same file.
    for a,b in [(payload(t,0x641fad0,0),payload(t,0x641fae8,0)),
                (payload(t,0x4585c0,32),payload(t,0x4585c1,32))]:
        try:
            check(a,b)
        except ValueError:
            continue
        raise ValueError('wrong destination accepted')
    return dict(target=elf.sha(t.blob), results=results, rejected=['wrong line','shifted message'])


if __name__ == '__main__':
    print(json.dumps(run(Path(sys.argv[1])), indent=2, sort_keys=True))
