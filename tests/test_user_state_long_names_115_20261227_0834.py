import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import user_state_long_names_115 as packet


def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob = s
        off = len(body); body += blob; rows.append((no, t, f, a, off, len(blob)))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names))]
    for no,t,f,a,off,size in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,0,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)

TEXT_VA = 0x1000
RODATA_VA = 0x4000
NAMES = [b'szi', b'leverage', b'margin_table_id', b'cum_funding',
         b'entry_ntl']
OFFSETS = [0x10, 0x0, 0x38, 0x18, 0x30]


def build(window_end_delta):
    """Argument set-up stream; the final lea rcx (field 0 name)
    ends window_end_delta bytes after the returned window end."""
    rodata = bytearray(b'Position')
    name_vas = []
    for name in NAMES:
        name_vas.append(RODATA_VA + len(rodata))
        rodata += name
    vtable_va = RODATA_VA + len(rodata)
    rodata += struct.pack('<QQ', 0, 8)
    code = bytearray()

    def lea_rip(reg_code, target):
        # 48 8d /r disp32, mod=00 rm=101
        at = TEXT_VA + len(code)
        code.extend(bytes([0x48, 0x8D, (reg_code << 3) | 5]))
        code.extend(struct.pack('<i', target - (at + 7)))

    def lea_item(reg_code, offset, reg_ext=False):
        # lea r, [r10+disp8]: REX.WB (0x49), plus REX.R for r9
        rex = 0x4D if reg_ext else 0x49
        code.extend(bytes([rex, 0x8D, 0x40 | (reg_code << 3) | 2,
                           offset & 0xFF]))

    # args[3:] pushed in reverse: vtable0, then fields 1..4
    # (name, len, value, vtable each), last pushed is vtable4.
    pushes = []
    for k in range(1, 5):
        pushes += [('const', name_vas[k]), ('imm', len(NAMES[k])),
                   ('item', OFFSETS[k]), ('const', vtable_va)]
    pushes = [('const', vtable_va)] + pushes
    for kind, value in reversed(pushes):
        if kind == 'imm':
            code.extend(bytes([0x6A, value]))
        elif kind == 'const':
            lea_rip(0, value)          # lea rax, [rip+...]
            code.append(0x50)          # push rax
        else:
            lea_item(0, value)         # lea rax, [r10+off]
            code.append(0x50)
    lea_rip(6, RODATA_VA)              # lea rsi, "Position"
    code.extend(b'\xba\x08\x00\x00\x00')  # mov edx, 8
    code.extend(b'\x41\xb8' + struct.pack('<I', len(NAMES[0])))
    lea_item(1, OFFSETS[0], reg_ext=True)  # lea r9, [r10+0x10]
    final_lea_at = TEXT_VA + len(code)
    lea_rip(1, name_vas[0])            # lea rcx, field 0 name
    code.extend(b'\x90' * 16)
    window = (TEXT_VA, final_lea_at + 7 - window_end_delta)
    data = make_elf([('.text', 1, 6, TEXT_VA, bytes(code)),
                     ('.rodata', 1, 2, RODATA_VA, bytes(rodata))])
    return data, window


class DecodeWindowTests(unittest.TestCase):
    def decode(self, window_end_delta):
        data, window = build(window_end_delta)
        old = packet.POSITION_WINDOW
        packet.POSITION_WINDOW = window
        self.addCleanup(setattr, packet, 'POSITION_WINDOW', old)
        return packet.decode_field5(data)

    def test_complete_window_decodes(self):
        name, fields = self.decode(0)
        self.assertEqual(name, 'Position')
        self.assertEqual([f['name'] for f in fields],
                         [n.decode() for n in NAMES])
        self.assertEqual([f['offset'] for f in fields], OFFSETS)

    def test_instruction_crossing_window_end_raises(self):
        # Final lea starts inside the window but its disp32 lies
        # past the window end; it must not supply field 0's name.
        with self.assertRaises(ValueError):
            self.decode(4)


if __name__ == '__main__':
    unittest.main()
