"""Tests for the RE-005 orphan queue writer packet tool.

The tool re-derives, from the authenticated hl-node 115
artifact only: the orphan queue header layout and file
initial values, the 0x1c-byte record layout the SIGCHLD
reap pass consumes, the complete RIP-relative census for
every queue word (disp-final and trailing-immediate
forms), the convert/wait call census, the slot
resolutions, the x28 stride-idiom census and the
process-module Location string census. The headline
finding is negative and must stay negative: no body
other than the refresh body and the reap pass itself
materialises any orphan queue global, so no
statically-addressing writer exists. Any drift must
fail the suite rather than silently rewrite the packet.
"""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 'orphan_queue_writer_static.py'
PACKET = (ROOT / 'research' / 'work-items' /
          'RE-005-node115-orphan-queue-writer')


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'orphan_queue_writer_static', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOL_MOD = load_tool()


def materialised():
    target = TOOL_MOD.TARGET
    if not target.is_file():
        return False
    with target.open('rb') as handle:
        return not handle.read(64).startswith(b'version https://')


@unittest.skipUnless(materialised(),
                     'hl-node artifact not materialised')
class OrphanQueueWriterPacketTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.data = TOOL_MOD.TARGET.read_bytes()
        cls.records = TOOL_MOD.analyze(cls.data)
        cls.saved = json.loads(
            (PACKET / 'records.json').read_text())

    def test_artifact(self):
        self.assertEqual(self.records['artifact']['size'],
                         105896032)
        self.assertEqual(
            self.records['artifact']['sha256'],
            'a6e2897cd051213d004802deca416e8eca62b7a8278'
            'fa39f249e98c3867b5301')

    def test_records_match_saved(self):
        self.assertEqual(self.records, self.saved)

    def test_queue_initial_values(self):
        init = self.records['queue_init']
        # lock byte free, capacity-position word zero,
        # buffer pointer is the dangling align-4 value,
        # length zero: the queue starts empty.
        self.assertEqual(init['lock_orphan'], 0)
        self.assertEqual(init['queue_word_e8'], 0)
        self.assertEqual(init['queue_base'], 4)
        self.assertEqual(init['queue_len'], 0)

    def test_queue_globals_only_in_refresh_and_reap(self):
        refresh = hex(TOOL_MOD.BODIES['refresh'])
        reap = hex(TOOL_MOD.BODIES['reap'])
        falsepos = hex(TOOL_MOD.BODIES['falsepos'])
        census = self.records['rip_census']
        for name in ('lock_orphan', 'queue_base', 'queue_len'):
            for site in census.get(name, []):
                self.assertIn(
                    site['in_body'], (refresh, reap),
                    '%s referenced from %s' % (name, site))
        # trailing-form hits for the lock outside refresh /
        # reap are exactly the slab_counter references in
        # the registry allocator bodies: the counter word
        # sits 8 bytes below the lock, so its disp-final
        # sites alias as k = 8 trailing hits for the lock.
        slab_ends = {s['disp_end']
                     for s in census['slab_counter']}
        for site in census.get('lock_orphan_trail', []):
            if site['in_body'] in (refresh, reap):
                continue
            self.assertEqual(site['k'], 8)
            self.assertIn(site['disp_end'], slab_ends)
        for site in census.get('queue_base_trail', []):
            self.assertEqual(
                site['in_body'],
                hex(TOOL_MOD.BODIES['falsepos']))
        for site in census.get('queue_len_trail', []):
            if site['in_body'] == refresh:
                self.assertEqual(site['k'], 1)
            else:
                self.assertEqual(site['in_body'], reap)
                self.assertEqual(site['k'], 8)
        # the capacity-position word's only disp-final hit
        # anywhere is the documented mid-instruction byte
        # pattern inside the unrelated constructor body
        # pinned as falsepos; its trailing-form hits are
        # arithmetic aliases of the lock sites (k = 8).
        for site in census.get('queue_word_e8', []):
            self.assertEqual(site['in_body'], falsepos)
        for site in census.get('queue_word_e8_trail', []):
            self.assertIn(site['in_body'], (refresh, reap))
            self.assertEqual(site['k'], 8)

    def test_capacity_word_reference_is_only_the_false_hit(self):
        census = self.records['rip_census']
        self.assertEqual(len(census['queue_word_e8']), 1)
        hit = census['queue_word_e8'][0]
        self.assertEqual(hit['disp_end'], '0x63ba622')
        self.assertEqual(hit['k'], 0)

    def test_no_imul_stride_in_process_bodies(self):
        sizes = {name: self.records['bodies'][name]['size']
                 for name in ('convert', 'wait', 'fdhelper',
                              'spawn')}
        for site in self.records['imul_0x1c_sites']:
            va = int(site, 16)
            for name, size in sizes.items():
                start = TOOL_MOD.BODIES[name]
                self.assertFalse(
                    start <= va < start + size,
                    'imul x28 pattern inside %s' % name)

    def test_refresh_length_test_is_trailing_form(self):
        census = self.records['rip_census']
        sites = census['queue_len_trail']
        refresh = hex(TOOL_MOD.BODIES['refresh'])
        mine = [s for s in sites if s['in_body'] == refresh]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]['k'], 1)
        self.assertEqual(mine[0]['disp_end'], '0x5cee6e7')

    def test_convert_has_no_direct_callers(self):
        # convert is reached only through its GOT slot,
        # and only from the reap pass.
        self.assertNotIn('convert',
                         self.records['call_census'])
        slot = self.records['rip_census']['convert_slot']
        bodies = {s['in_body'] for s in slot}
        self.assertEqual(bodies, {hex(TOOL_MOD.BODIES['reap'])})

    def test_wait_callers(self):
        callers = self.records['call_census']['wait']
        bodies = {}
        for site in callers:
            bodies.setdefault(site['in_body'], 0)
            bodies[site['in_body']] += 1
        self.assertEqual(bodies[hex(TOOL_MOD.BODIES['spawn'])],
                         3)
        for name in ('waituser', 'appwait_a', 'appwait_b'):
            self.assertEqual(
                bodies[hex(TOOL_MOD.BODIES[name])], 1)

    def test_waitpid_slot_only_convert_and_wait(self):
        refs = self.records['rip_census']['waitpid_slot']
        bodies = {s['in_body'] for s in refs}
        self.assertEqual(
            bodies,
            {hex(TOOL_MOD.BODIES['convert']),
             hex(TOOL_MOD.BODIES['wait'])})

    def test_stride_idiom_only_reap_in_process_region(self):
        idiom = self.records['stride_idiom_x28']
        in_region = [s for s in idiom
                     if TOOL_MOD.BODIES['reap'] <= int(s, 16)
                     < TOOL_MOD.BODIES['reap'] + 465]
        self.assertTrue(in_region)
        others = [s for s in idiom if s not in in_region]
        for site in others:
            body = TOOL_MOD.fde_of(
                TOOL_MOD.fde_table(), int(site, 16))
            self.assertNotEqual(body[0],
                                TOOL_MOD.BODIES['convert'])
            self.assertNotEqual(body[0],
                                TOOL_MOD.BODIES['wait'])

    def test_process_location_strings(self):
        strings = self.records['string_census']
        self.assertEqual(strings['process_path_count'], 1)
        self.assertEqual(strings['orphan_rs_count'], 1)

    def test_byte_pins(self):
        pins = self.records['byte_pins']
        self.assertEqual(pins['convert_pid_load']['bytes'],
                         '8b7e08')
        self.assertEqual(pins['wait_pid_load']['bytes'],
                         '458b7e08')
        self.assertEqual(pins['fdhelper_pidfd_idtype']
                         ['bytes'], 'bf03000000')


class ExactEntryTests(unittest.TestCase):
    def test_check_sha_and_va_slice_require_exact_inputs(self):
        self.assertIsNone(TOOL_MOD.check(True, "ok"))
        for bad in (1, "false"):
            with self.assertRaisesRegex(ValueError, "exact bool"):
                TOOL_MOD.check(bad, "x")
        with self.assertRaisesRegex(ValueError, "exact bool"):
            TOOL_MOD.check(True, 123)
        self.assertEqual(
            TOOL_MOD.sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        for bad in ("abc", bytearray(b"abc")):
            with self.assertRaisesRegex(ValueError, "exact bytes"):
                TOOL_MOD.sha(bad)
        secs = {"x": {"addr": 0, "offset": 0, "size": 4}}
        self.assertEqual(TOOL_MOD.va_slice(b"1234", secs, 1, 2), b"23")
        for va, size in ((True, 1), (0, -1), (-1, 1), (0, 1.0)):
            with self.assertRaisesRegex(ValueError, "va_slice requires"):
                TOOL_MOD.va_slice(b"1234", secs, va, size)


import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


class _I(int):
    pass


def _elf():
    data = bytearray(64 + 64 + 16)
    data[:6] = b"\x7fELF\x02\x01"
    _struct.pack_into("<Q", data, 40, 64)
    _struct.pack_into("<HHH", data, 58, 64, 1, 0)
    _struct.pack_into("<IIQQQQ", data, 64, 1, 3, 0, 0, 128, 11)
    data[128:139] = b"\x00.shstrtab\x00"
    return bytes(data)


def _load_helpers():
    # Extract the helpers by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "orphan_queue_writer_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name in ("sections", "stored_scan", "rel32_census", "rip_scan", "fde_of")]
    assert len(nodes) == 5
    ns = {"struct": _struct}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "orphan_queue_writer_static.py", "exec"), ns)
    return ns


class SectionsHxExactTests(_ut.TestCase):
    def test_sections_hx_exact(self):
        ns = _load_helpers()
        for args in [bytearray(_elf()), _B(_elf())]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["sections"](args)
        ns["sections"](_elf())
        blob = _struct.pack("<Q", 1) + b"\x00" * 8
        for args in [(bytearray(blob), {"x": 1}), (_B(blob), {"x": 1}),
                     (blob, {"x": True}), (blob, {"x": _I(1)})]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["stored_scan"](*args)
        self.assertEqual(ns["stored_scan"](blob, {"x": 1}), {"x": ["0x0"]})
        secs = {".text": {"addr": 0, "offset": 0, "size": 16}}
        for bad in [bytearray(blob), _B(blob)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["rel32_census"](bad, secs, [], {})
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["rip_scan"](bad, secs, [])
        self.assertEqual(ns["rel32_census"](blob, secs, [], {}), {})
        for bad in [True, _I(1)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["fde_of"]([(0, 10)], bad)
        self.assertEqual(ns["fde_of"]([(0, 10)], 1), (0, 10))



class ImulScanDecodeTests(unittest.TestCase):
    """Unit tests for ModRM/SIB/disp decoding in imul_scan (issue #19645)."""

    def _scan(self, blob: bytes, base: int = 0x1000) -> list[str]:
        secs = {'.text': {'addr': base, 'offset': 0, 'size': len(blob)}}
        return TOOL_MOD.imul_scan(blob, secs)

    def test_register_form_imm8_at_plus_2(self):
        # 48 6b c8 1c = imul rcx, rax, 28; 6b c8 1c = imul eax, ecx, 28
        self.assertEqual(self._scan(bytes.fromhex('486bc81c')), ['0x1001'])
        self.assertEqual(self._scan(bytes.fromhex('6bc81c')), ['0x1000'])

    def test_false_positive_stray_0x1c_at_plus_3_rejected(self):
        # 6b c8 05 1c = imul eax, ecx, 5 followed by stray 0x1c byte
        self.assertEqual(self._scan(bytes.fromhex('6bc8051c')), [])

    def test_mod0_forms_and_rip_relative_disp32(self):
        # mod=0 rm=0: 6b 00 1c (imul eax, [rax], 28) -> imm8 at +2
        self.assertEqual(self._scan(bytes.fromhex('6b001c')), ['0x1000'])
        # mod=0 rm=5 (RIP-rel disp32): 48 6b 05 44332211 1c -> imm8 at +6
        self.assertEqual(self._scan(bytes.fromhex('486b05443322111c')), ['0x1001'])
        # mod=0 rm=4 SIB base!=5: 6b 04 20 1c -> imm8 at +3
        self.assertEqual(self._scan(bytes.fromhex('6b04201c')), ['0x1000'])
        # mod=0 rm=4 SIB base==5 (disp32): 6b 04 25 44332211 1c -> imm8 at +7
        self.assertEqual(self._scan(bytes.fromhex('6b0425443322111c')), ['0x1000'])

    def test_mod1_and_mod2_with_and_without_sib(self):
        # mod=1 rm=0 (disp8): 6b 40 08 1c -> imm8 at +3
        self.assertEqual(self._scan(bytes.fromhex('6b40081c')), ['0x1000'])
        # mod=1 rm=4 (SIB + disp8): 6b 44 24 08 1c -> imm8 at +4
        self.assertEqual(self._scan(bytes.fromhex('6b4424081c')), ['0x1000'])
        # mod=2 rm=0 (disp32): 6b 80 44332211 1c -> imm8 at +6
        self.assertEqual(self._scan(bytes.fromhex('6b80443322111c')), ['0x1000'])
        # mod=2 rm=4 (SIB + disp32): 6b 84 24 44332211 1c -> imm8 at +7
        self.assertEqual(self._scan(bytes.fromhex('6b8424443322111c')), ['0x1000'])

    def test_truncated_instructions_do_not_crash_or_match(self):
        for raw_hex in ('6b', '6bc8', '6b0544332211', '6b04', '6b0425443322', '6b442408'):
            self.assertEqual(self._scan(bytes.fromhex(raw_hex)), [])


if __name__ == '__main__':
    unittest.main()
