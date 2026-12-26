"""66h near branches (E8/E9/0F 8x) take a rel16 displacement when there is
no REX.W: the decoder must read 2 displacement bytes, report the shorter
length, and truncate the target RIP to 16 bits.  REX.W and rel8 forms are
unchanged.  One consolidated regression test for the whole *_115 decoder
family (issues #26561, #26562, #26563, #26567, #26568, #26569, #26578,
#26579, #26580, #26584, #26585, #26586, #26591, #26593, #26596).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

VA = 0x12340000

REL16_CASES = (
    (bytes.fromhex('66e81000'), 4, 0x14),        # call rel16, +0x10
    (bytes.fromhex('66e9f0ff'), 4, 0xFFF4),      # jmp rel16, -0x10
    (bytes.fromhex('660f821000'), 5, 0x15),      # jb rel16, +0x10
)
CONTROL_CASES = (
    (bytes.fromhex('e810000000'), 5, VA + 0x15),        # call rel32
    (bytes.fromhex('6648e810000000'), 7, VA + 0x17),    # REX.W wins over 66h
    (bytes.fromhex('0f8210000000'), 6, VA + 0x16),      # jb rel32
    (bytes.fromhex('66eb10'), 3, VA + 0x13),            # jmp rel8 unchanged
)


class StubImage:
    """Minimal image for the Insn-style decoders: cache + read(va, n)."""

    def __init__(self, code):
        self.cache = {}
        self.code = bytes(code) + bytes(16)

    def read(self, va, n):
        off = va - VA
        return self.code[off:off + n]


def via_image(mod, code):
    insn = mod.decode(StubImage(code), VA)
    return insn.length, insn.target


def via_form(mod, code):
    form = mod.decode(bytes(code) + bytes(16), VA)
    return form['len'], form['target']


def via_read(mod, code):
    buf = bytes(code) + bytes(16)
    insn = mod.decode(lambda va, n: buf[va - VA:va - VA + n], VA)
    return insn.size, insn.target


def via_transport(mod, code):
    insn = mod.decode(bytes(code) + bytes(16), VA)
    return insn.length, insn.a[1]


IMAGE_STYLE = ('re006_tif_codec_115', 'risk_outcome_kind_codec_115',
               're015_chain_codec_115', 're015_spot_mark_codec_115',
               'dex_kind_state_codec_115')
FORM_STYLE = ('re16_state_compose115', 're21_tx_admission115',
              'rmp_map_pairs_115', 're11_call_family115',
              're11_transient_storage115')
READ_STYLE = ('bole_rate115', 'twap_slice_115', 'vault_withdraw_gate_115',
              'vault_base_conversion115')

ADAPTERS = {}
for _name in IMAGE_STYLE:
    ADAPTERS[_name] = via_image
for _name in FORM_STYLE:
    ADAPTERS[_name] = via_form
for _name in READ_STYLE:
    ADAPTERS[_name] = via_read
ADAPTERS['transport_poll_shells_115'] = via_transport


class Rel16NearBranch(unittest.TestCase):
    def test_rel16_forms(self):
        for name, adapter in sorted(ADAPTERS.items()):
            mod = __import__(name)
            for code, length, target in REL16_CASES:
                with self.subTest(tool=name, code=code.hex()):
                    self.assertEqual(adapter(mod, code), (length, target))

    def test_controls_unchanged(self):
        for name, adapter in sorted(ADAPTERS.items()):
            mod = __import__(name)
            for code, length, target in CONTROL_CASES:
                with self.subTest(tool=name, code=code.hex()):
                    self.assertEqual(adapter(mod, code), (length, target))


if __name__ == '__main__':
    unittest.main()
