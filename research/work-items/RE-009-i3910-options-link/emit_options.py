"""Read only post-ThinLTO objects from two public Rust probes."""
from pathlib import Path
import json
import sys

WORK = Path('research/work-items')
sys.path[:0] = [str(WORK / ('RE-009-i3910-' + k)) for k in ('family-link', 'home-placement')]
from emit import unwind
from extract import check, elf, function, relas, symbols


class Excerpts:
    def __init__(self):
        self.data = {}
        self.files = {}
        self.edges = {}
        self.units = {}

    def select(self, role, name, path):
        if role == 'reserve':
            obj = elf(path)
            sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
            sec = obj.get_section(sym['st_shndx'])
            check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                  sym['st_size'] == sec['sh_size'] and sec.name == '.text.unlikely.' + name,
                  'cold reserve function')
            refs = sorted(relas(obj, sec.name))
        else:
            obj, sec, refs = function({name: [path]}, name)
        self.files[role] = path
        self.edges[role] = {p: (k, a, n, s, v) for p, k, a, n, s, v in refs}
        self.units.setdefault(path, len(self.units))
        self.data[role] = dict(unit=self.units[path], symbol=name, raw=sec.data().hex(),
                               fields=[[p, k, a, n] for p, k, a, n, *_ in refs])
        if role not in ('drop', 'clear', 'reserve'):
            self.data[role].update(unwind(obj, name))

    def pick(self, paths, role, token, length):
        name, path = self.find(paths, token, length)
        self.select(role, name, path)

    @staticmethod
    def find(paths, token, length):
        hits = []
        for name, choices in paths.items():
            if token in name:
                for path in choices:
                    text = elf(path).get_section_by_name('.text.' + name)
                    if text['sh_size'] == length:
                        hits.append((name, path))
        check(len(hits) == 1, 'nonunique ' + token + ' ' + str(len(hits)))
        return hits[0]

    def follow(self, paths, parent, offset, role, token):
        k, add, label, sec, value = self.edges[parent][offset]
        check((k, add, value) == (4, -4, 0) and token in label, 'direct reference ' + role)
        name = label.removeprefix('.text.')
        if role == 'reserve':
            path, = paths['unlikely.' + name]
        elif sec:
            path = self.files[parent]
        else:
            path, = [p for p in paths[name]
                     if elf(p).get_section_by_name('.symtab').get_symbol_by_name(name)[0]
                     ['st_info']['bind'] != 'STB_LOCAL']
        self.select(role, name, path)


def collect(hub, family):
    out = Excerpts()
    h = symbols(hub)
    out.pick(h, 'arc', '9drop_slow17h', 409)
    out.pick(h, 'inner', 'ArcInner', 351)
    out.pick(h, 'block_native', 'BlockBasedOptions$GT$17h', 44)
    out.pick(h, 'descriptors', 'ColumnFamilyDescriptor', 221)
    for parent, offset, role, token in [
            ('arc', 20, 'clear', '5clear17h'),
            ('arc', 38, 'drop', '4drop17h'),
            ('arc', 94, 'options', 'OptionsMustOutliveDB'),
            ('arc', 261, 'vec', 'vec..Vec'),
            ('inner', 38, 'evm_map', 'SingleThreaded'),
            ('options', 143, 'block', 'BlockBasedOptionsMustOutliveDB'),
            ('descriptors', 174, 'release', 'ColumnFamilyDescriptor')]:
        out.follow(h, parent, offset, role, token)
    f = symbols(family)
    root, = (n for n in f if 'DBCommon' in n and '7open_cf17h' in n)
    for pos, k, a, label, *_ in function(f, root)[2]:
        if pos == 371:
            check(k == 4 and a == -4 and '9from_iter17h' in label, 'collector edge')
            path, = f[label]
            out.select('collect', label, path)
    out.follow(f, 'collect', 541, 'reserve', 'do_reserve_and_handle')
    return out.data


if __name__ == '__main__':
    print(json.dumps(collect(*map(Path, sys.argv[1:])), sort_keys=True, separators=(',', ':')))
