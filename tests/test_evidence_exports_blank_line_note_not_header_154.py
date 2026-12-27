import importlib, importlib.util, os, sys, tempfile, types, unittest
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
art = types.ModuleType('artifacts')
art.canonical_manifest_path = lambda name: Path(name)
art.manifest_path_key = lambda name: name.casefold()
sys.modules['artifacts'] = art
m = load('evidence_exports')
class T(unittest.TestCase):
    def comparable(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'export.objdump.txt'
            path.write_bytes(data)
            return m.comparable_export(path)
    def test_blank_line_evidence_note_is_not_a_header(self):
        def export(note):
            return (b'/a/node: file format elf64-x86-64\n\n'
                    b'Disassembly of section .text:\n\n'
                    b'  10:\t90\tnop\n\n' + note +
                    b': file format elf64-x86-64\n  11:\t90\tnop\n')
        self.assertNotEqual(self.comparable(export(b'alpha')),
                            self.comparable(export(b'beta')))
    def test_leading_and_concatenated_headers_still_normalized(self):
        def export(node):
            run = (b'\n' + node + b':     file format elf64-x86-64\n\n\n'
                   b'Disassembly of section .text:\n\n'
                   b'  10:\t90\tnop\n')
            return run + run
        self.assertEqual(self.comparable(export(b'/a/node')),
                         self.comparable(export(b'/b/node')))
        self.assertEqual(self.comparable(export(b'/a/node')).count(b'<binary>:'), 2)
if __name__ == '__main__': unittest.main()
