"""RE-015 (3909): node 115 node_config.json watcher constructor 0x2c7ee90, partial rebuild evidence checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-015-node115-node-config-watcher'
_SPEC = importlib.util.spec_from_file_location('re015_node_config_watcher_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class NodeConfigWatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.computed = verify.analyze()
        cls.elf = verify.Elf((verify.ROOT / verify.TARGET_REL).read_bytes())

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-node-config-watcher/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callers.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/loader.rs', 'harness/app/src/main.rs', 'harness/app/src/node_config.rs', 'harness/layout/Cargo.toml', 'harness/layout/src/main.rs', 'harness/libapp/Cargo.toml', 'harness/libapp/src/main.rs', 'harness/modtime/Cargo.toml', 'harness/modtime/src/lib.rs', 'harness/ncl/Cargo.toml', 'harness/ncl/src/lib.rs', 'harness/ncl/src/loader.rs', 'layout.txt', 'libcrate.py', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'variants/always.rs', 'variants/asstr.rs', 'variants/closarg.rs', 'variants/closure.rs', 'variants/direct.rs', 'variants/flat.rs', 'variants/gen.rs', 'variants/gendirect.rs', 'variants/genref.rs', 'variants/helper.rs', 'variants/iflet.rs', 'variants/ivl.rs', 'variants/ivlflat.rs', 'variants/ivlflat2.rs', 'variants/ivlflat3.rs', 'variants/late.rs', 'variants/letblock.rs', 'variants/lettup.rs', 'variants/mtch.rs', 'variants/mtchw.rs', 'variants/mutw.rs', 'variants/refpath.rs', 'variants/tailcall.rs', 'variants/tup.rs', 'verify.py'])
        lines = [x for x in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 30)
        for line in lines:
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(verify.as_recorded(self.computed, self.rec), self.rec)
        # Only a name the record lacked may be new; a changed name or referent still differs.
        for key in ('label', 'ref'):
            changed = json.loads(json.dumps(self.computed))
            row = next(r for r in changed['refs'] if r.get('label') and r['ref'] == '0x26a3270')
            row[key] = 'other'
            self.assertNotEqual(verify.as_recorded(changed, self.rec), self.rec)

    def test_partial_status_is_explicit(self) -> None:
        f, r = self.rec['function'], self.rec['rebuild']
        self.assertEqual(self.rec['status'], 'partial')
        self.assertEqual((f['start'], f['end'], f['size']), ('0x2c7ee90', '0x2c7f0f5', 613))
        self.assertFalse(f['registered'])
        self.assertFalse(r['equal'])
        self.assertFalse(r['masked_equal'])
        self.assertEqual((r['ours_size'], r['node_insns'], r['matched_insns_stack_offsets_masked']), (598, 143, 135))

    def test_template_and_callees(self) -> None:
        self.assertEqual(self.rec['template_0x4415b4']['text'], '/hyperliquid_data/node_config.json')
        calls = dict((x['at'], x) for x in self.rec['refs'])
        self.assertEqual(calls['0x2c7ef06']['relative_word_at_ref'], '0x15027d0')
        self.assertEqual(calls['0x2c7ef53']['ref'], '0x26a3270')
        self.assertEqual(calls['0x2c7eea7']['relative_word_at_ref'], '0x64f06c0')

    def test_layout_proof_both_instances(self) -> None:
        m = self.rec['layout_match']
        self.assertEqual(m['node_fn'], dict(interval='80', last_check='88', reloads='104', mtime='112'))
        self.assertEqual(m['node_sibling'], dict(interval='56', last_check='64', reloads='80', mtime='88'))
        self.assertTrue(m['fixed_offset_fn'] and m['fixed_offset_sibling'])
        self.assertFalse(m['naive_fn'] or m['naive_sibling'] or m['u64_fn'])

    def test_offline_log_carries_numbers(self) -> None:
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('check: records.json reproduces', log)
        self.assertIn('with stack offsets masked 135 / 143', log)
        self.assertEqual(sum(1 for x in log.splitlines() if 'insns-matched(stack masked)' in x), 24)

    def test_sibling_format_args_from_node(self) -> None:
        e = self.elf
        t = e.read(0x43EC01, 33)
        self.assertEqual((t[:3], t[3:26], t[26:28], t[28:33]), (bytes.fromhex('c0c017'), b'/file_mod_time_tracker/', bytes.fromhex('c005'), b'.json'))
        self.assertEqual(e.read(0x453AA0, 16), (1).to_bytes(8, 'little') + bytes(8))
        self.assertEqual(e.relative[0x63FC0F8], 0x4659BF)
        self.assertEqual(e.read(0x4659BF, 12), b'firewall_ips')

    def test_node_callers_supply_locations(self) -> None:
        # Four source sites, each emitted twice. Distinct Location addresses
        # and both copies of each call are part of the observation.
        e = self.elf
        sites = [
            (0x2ae6d70, 0x2ae6f9b, 0x6447e00, 376, 9),
            (0x2aeaef0, 0x2aeb602, 0x6447ef0, 444, 17),
            (0x2af0660, 0x2af08a7, 0x6447f50, 77, 13),
            (0x2af0660, 0x2af0c62, 0x6447fc8, 101, 17),
            (0x2cb2570, 0x2cb279b, 0x644e1a0, 376, 9),
            (0x2cb6500, 0x2cb6c22, 0x644e290, 444, 17),
            (0x2cbbbe0, 0x2cbbeb3, 0x644e2f0, 77, 13),
            (0x2cbbbe0, 0x2cbc267, 0x644e368, 101, 17),
        ]
        _, va, size, offset, _ = next(s for s in e.secs if s[0] == '.text')
        text = e.data[offset:offset + size]
        calls = {}
        for match in re.finditer(b'\xe8', text[:-4]):
            pos = match.start()
            dest = va + pos + 5 + struct.unpack_from('<i', text, pos + 1)[0]
            if dest in (verify.FN_VA, verify.SIB_VA):
                calls[va + pos] = dest
        self.assertEqual(set(calls), {row[1] for row in sites})
        def targets(code, begin):
            loc, out, edge = verify.MD.disasm(code, begin)
            self.assertEqual((loc.mnemonic, loc.op_str.split(',')[0]), ('lea', 'rsi'))
            self.assertEqual(out.mnemonic, 'lea')
            self.assertTrue(out.op_str.startswith('rdi, [rsp + '))
            self.assertEqual(edge.mnemonic, 'call')
            return verify.rip_target(loc), verify.rip_target(edge)

        for start, call, location, line, col in sites:
            ins = list(verify.MD.disasm_lite(e.fn(start), start))
            i = next(i for i, row in enumerate(ins) if row[0] == call)
            begin = ins[i - 2][0]
            code = e.read(begin, call + 5 - begin)
            target = verify.FN_VA if line in (444, 101) else verify.SIB_VA
            self.assertEqual(targets(code, begin), (location, target))
            self.assertEqual(calls[call], target)
            # Keep the opcodes valid but independently change each rel32.
            for index, offset in enumerate((3, len(code) - 4)):
                bad = bytearray(code)
                bad[offset] ^= 1
                self.assertNotEqual(targets(bad, begin)[index], (location, target)[index])
            path = b'node/src/hl_node.rs' if line in (376, 444) else b'node/src/startup.rs'
            self.assertEqual(struct.unpack('<QII', e.read(location + 8, 16)), (len(path), line, col))
            self.assertEqual(e.read(e.relative[location], len(path)), path)

    def test_location_forwarded_to_both_loaders(self) -> None:
        for start, site, loader in ((verify.FN_VA, 0x2c7ef53, 0x26a3270),
                                    (verify.SIB_VA, 0x2c7f1e2, 0x26a3cb0)):
            ins = list(verify.MD.disasm(self.elf.fn(start), start))
            i = next(i for i, x in enumerate(ins) if x.address == site)
            writes = [(x.mnemonic, x.op_str) for x in ins[:i]
                      if any(x.reg_name(reg).startswith('r13') for reg in x.regs_access()[1])]
            self.assertEqual(writes, [('mov', 'r13, rsi')])
            self.assertEqual((ins[i - 1].mnemonic, ins[i - 1].op_str), ('mov', 'rcx, r13'))
            self.assertEqual((ins[i].mnemonic, verify.rip_target(ins[i])), ('call', loader))

    def test_initial_load_uses_the_stamp_saved_before_decode(self) -> None:
        for start, stat, success, load, mode, interval, stores in (
            (verify.FN_VA, 0x2c7ef06, 0x2c7ef33, 0x2c7ef53, 0x2c7efb5, 0x2c7eff1, {
                0x2c7ef37: 'mov dword ptr [rsp + 4], eax',
                0x2c7ef40: 'mov qword ptr [rsp + 0x40], rax',
                0x2c7efff: 'mov dword ptr [rbx + 0x58], 0',
                0x2c7f00e: 'mov eax, dword ptr [rsp + 4]',
                0x2c7f012: 'mov dword ptr [rbx + 0x70], eax',
                0x2c7f015: 'mov rax, qword ptr [rsp + 0x40]',
                0x2c7f01a: 'mov qword ptr [rbx + 0x74], rax',
            }),
            (verify.SIB_VA, 0x2c7f199, 0x2c7f1c6, 0x2c7f1e2, 0x2c7f238, 0x2c7f26c, {
                0x2c7f1c6: 'mov ebp, dword ptr [rsp + 0xc]',
                0x2c7f1cf: 'mov qword ptr [rsp + 0x58], rax',
                0x2c7f27a: 'mov dword ptr [rbx + 0x40], 0',
                0x2c7f289: 'mov dword ptr [rbx + 0x58], ebp',
                0x2c7f28c: 'mov rax, qword ptr [rsp + 0x58]',
                0x2c7f291: 'mov qword ptr [rbx + 0x5c], rax',
            }),
        ):
            code = {i.address: i for i in verify.MD.disasm(self.elf.fn(start), start)}
            self.assertEqual(code[stat].mnemonic, 'call')
            self.assertEqual(self.elf.relative[verify.rip_target(code[stat])], 0x15027d0)
            self.assertEqual(code[stat + 6].op_str, 'dword ptr [rsp + 8], 1')
            self.assertEqual(code[stat + 11].mnemonic, 'jne')
            self.assertEqual(verify.rip_target(code[stat + 11]), success)
            self.assertLess(success, load)
            self.assertEqual(code[load].mnemonic, 'call')
            self.assertEqual(verify.rip_target(code[mode]), verify.BUILD_MODE_STATE)
            self.assertEqual(code[interval].op_str, 'rax, 0x4014000000000000')
            for pc, expected in stores.items():
                self.assertEqual(f'{code[pc].mnemonic} {code[pc].op_str}', expected)

    def test_error_fields(self) -> None:
        e = self.elf

        reload_fn = 0x2c7e9d0
        self.assertEqual(e.fde_end[reload_fn], 0x2c7ee87)
        code = {start: {a: m + ' ' + ops for a, _, m, ops in verify.MD.disasm_lite(e.fn(start), start)}
                for start in (0x2aeaef0, verify.FN_VA, verify.SIB_VA, reload_fn)}

        def at(start, va, expected):
            self.assertEqual(code[start][va], expected)

        def dest(va):
            ins = next(verify.MD.disasm(e.read(va, 15), va))
            return verify.rip_target(ins)

        at(verify.FN_VA, 0x2c7f006, 'mov qword ptr [rbx + 0x68], 0')
        at(verify.SIB_VA, 0x2c7f1e7, 'movabs rcx, 0x8000000000000000')
        at(verify.SIB_VA, 0x2c7f1fb, 'lea rsi, [rcx + 1]')
        at(verify.SIB_VA, 0x2c7f1ff, 'cmp rdx, rsi')
        at(verify.SIB_VA, 0x2c7f202, 'jne 0x2c7f224')
        at(verify.SIB_VA, 0x2c7f281, 'mov qword ptr [rbx + 0x50], 0')

        # The node_config success path copies +0x60..+0x70 from rsp+0x3e0
        # to rsp+0x3210. Its +0x68 word feeds the failed-load report.
        at(0x2aeaef0, 0x2aeb5fa, 'lea rdi, [rsp + 0x3e0]')
        at(0x2aeaef0, 0x2aeb62f, 'movups xmm0, xmmword ptr [rsp + 0x440]')
        at(0x2aeaef0, 0x2aeb637, 'movaps xmmword ptr [rsp + 0x3270], xmm0')
        at(0x2aeaef0, 0x2aeb6a7, 'cmp qword ptr [rsp + 0x3278], 0')
        at(0x2aeaef0, 0x2aeb6b0, 'je 0x2aeb768')
        at(0x2aeaef0, 0x2aeb6b6, 'lea rax, [rsp + 0x3278]')
        at(0x2aeaef0, 0x2aeb6be, 'mov qword ptr [rsp + 0x278], rax')
        at(0x2aeaef0, 0x2aeb6e7, 'lea rax, [rsp + 0x278]')
        at(0x2aeaef0, 0x2aeb6ef, 'mov qword ptr [rsp + 0x1bd0], rax')
        self.assertEqual(dest(0x2aeb6f7), 0x29b0270)
        self.assertEqual(dest(0x2aeb706), 0x443c67)
        self.assertEqual(dest(0x29b0276), 0x1456ae0)
        self.assertEqual(e.relative[dest(0x2aeb762)], 0x150b310)
        self.assertEqual(e.read(0x443c67, 43), b'(Last load of FileModTimeTracker failed: \xc0\x00')
        # The firewall reload uses the same loader, checks its distinct
        # failure niche and replaces a nullable, drop-bearing error word.
        self.assertEqual(e.relative[dest(0x2c7e9ff)], 0x154ce40)
        self.assertEqual(e.relative[dest(0x2c7ea20)], 0x15027d0)
        at(reload_fn, 0x2c7e9e7, 'lea r12, [rdi + 0x38]')
        at(reload_fn, 0x2c7ea5a, 'cmp eax, dword ptr [rbx + 0x58]')
        at(reload_fn, 0x2c7ea96, 'call 0x26a3cb0')
        at(reload_fn, 0x2c7ea9b, 'movabs rax, 0x8000000000000000')
        at(reload_fn, 0x2c7eaa5, 'lea rcx, [rax + 1]')
        at(reload_fn, 0x2c7eaa9, 'cmp qword ptr [rsp + 0xa8], rcx')
        at(reload_fn, 0x2c7eab1, 'jne 0x2c7eb83')
        at(reload_fn, 0x2c7eab7, 'mov rax, qword ptr [rsp + 0xb0]')
        at(reload_fn, 0x2c7eabf, 'mov qword ptr [rsp + 0x20], rax')
        self.assertEqual(dest(0x2c7eb03), 0x432625)
        self.assertEqual(e.read(0x432625, 45), b'&Error updating FileModTimeTracker for \xc0\x02: \xc0\x00')
        self.assertEqual(e.relative[dest(0x2c7eaf7)], 0x1457050)
        self.assertEqual(dest(0x1457053), 0x1456ae0)
        self.assertEqual(e.relative[dest(0x2c7eb50)], 0x150b310)
        at(reload_fn, 0x2c7eb56, 'mov r15, qword ptr [rsp + 0x20]')
        at(reload_fn, 0x2c7eb69, 'mov qword ptr [rbx + 0x50], r15')
        at(reload_fn, 0x2c7ed41, 'mov dword ptr [rbx + 0x58], eax')
        at(reload_fn, 0x2c7ed48, 'mov dword ptr [rbx + 0x5c], eax')
        at(reload_fn, 0x2c7ed4f, 'mov dword ptr [rbx + 0x60], eax')
        at(reload_fn, 0x2c7ed60, 'mov qword ptr [rbx + 0x50], 0')
        for site in (0x2c7eb5b, 0x2c7ed52):
            at(reload_fn, site, 'mov rdi, qword ptr [rbx + 0x50]')
            at(reload_fn, site + 4, 'test rdi, rdi')
            at(reload_fn, site + 7, f'je {site + 14:#x}')
            at(reload_fn, site + 9, 'mov rax, qword ptr [rdi]')
            at(reload_fn, site + 12, 'call qword ptr [rax]')

    def test_libcrate_log_and_sources(self) -> None:
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('size 601/613 positional-masked-equal 116 insns-matched 132/143 (stack masked 136/143)', log)
        self.assertIn('size 589/595 positional-masked-equal 86 insns-matched 128/134 (stack masked 132/134)', log)
        self.assertIn("text 'firewall_ips'", log)
        lib = (PACKET / 'harness' / 'ncl' / 'src' / 'lib.rs').read_text(encoding='utf-8')
        self.assertIn('pub(crate) fn build_mode', lib)
        self.assertIn('/file_mod_time_tracker/', lib)


if __name__ == '__main__':
    unittest.main()
