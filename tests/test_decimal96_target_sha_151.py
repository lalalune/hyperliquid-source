import hashlib, struct, sys, unittest
from pathlib import Path
import importlib, importlib.util, os, sys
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
d = load('decimal96')
class T(unittest.TestCase):
    def test_unauthenticated_image_attests_its_own_digest(self):
        size = d.END + 0x1000
        data = bytearray(size)
        for va, expected in d.ANCHORS.items():
            raw = bytes.fromhex(expected); data[va:va+len(raw)] = raw
        rela_off = 0x1000
        data[rela_off:rela_off+24] = struct.pack('<QQq', 0x64e4d00, 8, d.START)
        secs = [
            {'name':'.text','type':1,'flags':2,'address':0,'offset':0,'size':size},
            {'name':'.rela.dyn','type':4,'flags':2,'address':rela_off,'offset':rela_off,'size':24},
        ]
        d.sections = lambda image: secs
        d.eh_frame_records = lambda image, s: (None, [{'start':d.START,'end':d.END}])
        record = d.analyze(bytes(data), authenticate=False)
        self.assertEqual(record['target_sha256'], hashlib.sha256(bytes(data)).hexdigest())
        self.assertNotEqual(record['target_sha256'], d.SHA)
if __name__=='__main__': unittest.main()
