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
import unittest

import struct
m=load('extended_error_slots')
def elf(entries):
    names=b'\0.rela.dyn\0.rela.plt\0.shstrtab\0'
    rela=b''.join(struct.pack('<QQq',a,8,v) for a,v in entries)
    hdr=bytearray(64); hdr[:6]=b'\x7fELF\x02\x01'
    rela_off=64; names_off=rela_off+len(rela); shoff=names_off+len(names)
    shoff=(shoff+7)&~7
    struct.pack_into('<Q',hdr,40,shoff); struct.pack_into('<HHH',hdr,58,64,4,3)
    def sh(name,typ,off,size):
        return struct.pack('<IIQQQQIIQQ',name,typ,0,0,off,size,0,0,1,0)
    data=bytes(hdr)+rela+names
    data+=bytes(shoff-len(data))
    data+=sh(0,0,0,0)+sh(1,4,rela_off,len(rela))+sh(11,4,names_off,0)+sh(21,3,names_off,len(names))
    return data
class T(unittest.TestCase):
    def test_duplicate_slot_is_refused(self):
        with self.assertRaises(ValueError): m.relocations(elf([(0x1000,111),(0x1000,222)]))
    def test_distinct_slots_still_map(self):
        self.assertEqual(m.relocations(elf([(0x1000,111),(0x2000,222)])),{0x1000:111,0x2000:222})
if __name__=='__main__': unittest.main()
