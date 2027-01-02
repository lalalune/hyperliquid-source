"""Negative controls: the same probe without the iter() inline hint or without the (key, value) map."""
import importlib.util
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rebuild', HERE / 'rebuild.py')
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)
image = rb.Image(rb.NODE.read_bytes())
base = (HERE / 'l1_map.rs').read_text()
HINT = '    #[inline]\n    pub fn iter('
MAP = 'self.iter().map(|(k, v)| (k, v))'
if not (base.count(HINT) == 1 and base.count(MAP) == 1):
    raise AssertionError()
VARIANTS = [
    ('no inline hint on iter', base.replace(HINT, '    pub fn iter(')),
    ('entries(self.iter())', base.replace(MAP, 'self.iter()')),
    ('both', base.replace(HINT, '    pub fn iter(').replace(MAP, 'self.iter()')),
]
target = image.body(0x4e03d60)
for name, text in VARIANTS:
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as out:
        out = Path(out)
        (out / 'l1_map.rs').write_text(text)
        (out / 'probe.rs').write_bytes((HERE / 'probe.rs').read_bytes())
        rb.subprocess.run(['rustc', '+1.95.0', *rb.FLAGS, '--out-dir', str(out), str(out / 'probe.rs')], check=True)
        found = dict()
        for path in sorted(out.glob('probe.probe.*.rcgu.o')):
            for sym, body, fields in rb.read_object(path):
                found.setdefault(sym, (body, fields))
        plain = rb.demangle(sorted(found))
        for sym, (body, fields) in sorted(found.items()):
            if not any(rb.re.search(p, plain[sym]) for p in rb.SELECT):
                continue
            ok = len(body) == len(target) and rb.compare(body, target, fields)['relocation_qualified']
            print(name, ':', len(body), 'B against 337 B at 0x4e03d60,', 'equal outside relocations' if ok else 'differs')
