"""The owner rules for foundation, assets, vaults, l1-shared and staking (RE-001 #11362, node #115)."""
import collections
import copy
import hashlib
import sys
import types
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-ownership-rules'
spec = importlib.util.spec_from_file_location('ownership_rules_check', PACKET / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries

class OwnershipRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = check.table('effects.tsv')
        cls.by = {r['address']: r for r in cls.rows}
        cls.travel = {(r['file'], int(r['line'])): r for r in check.table('travelling-lines.tsv')}
        cls.types = check.table('types.tsv')
        cls.answers = check.table('answers.tsv')
        cls.third = check.table('answers-round-3.tsv')
        cls.groups = check.table('equal-body-conflicts.tsv')
        cls.ruled = check.table('type-owners.tsv', PACKET.parent / 'RE-001-node115-function-owners')

    def errors(self, change=None, address=None):
        rows = self.rows
        if address:
            rows = [copy.copy(r) if r['address'] == address else r for r in rows]
            next(r for r in rows if r['address'] == address).update(change)
        return check.check_tables(rows, self.travel, self.types, self.ruled, self.answers)

    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_follow_the_rules(self):
        self.assertEqual(self.errors(), [])
        self.assertEqual(len(self.rows), 13748)

    def test_corrupted_rows_are_found(self):
        self.assertIn('0x2bb7270: a weak row changes an owner', self.errors({'strength': 'weak'}, '0x2bb7270'))
        self.assertIn('0x2bb7270: R5a without a line that stays at home', self.errors({'evidence': 'l1/src/qtys/impl_wei.rs:6'}, '0x2bb7270'))
        self.assertIn('0x529bdc0: change is retag, not keep',
                      self.errors({'owner_on_main': 'foundation', 'owner_under_rules': 'foundation/vendored-crates'}, '0x529bdc0'))
        for rule in ('R5', 'R6'):
            row = dict(self.by['0x529bdc0'], rule=rule, strength='probable', owner_under_rules='vaults', change='move')
            self.assertIn(f"0x529bdc0: {rule} changes an owner", check.check_tables([row], {}, [], []))
        peer = next(r['address'] for r in self.rows if r['scope'] == 'peer')
        self.assertIn(f'{peer}: scope is wrong', self.errors({'scope': 'five'}, peer))
        self.assertIn('0x28a01e0: UniqueKeyState is only probable', self.errors({'strength': 'strong'}, '0x28a01e0'))
        types = [dict(t, owner='evm') if t['type'] == 'EvmContract' else t for t in self.types]
        self.assertIn('EvmContract: type-owners.tsv says component:assets (reviewed)', check.check_tables(self.rows, self.travel, types, self.ruled))

    def test_answers_and_decided_types(self):
        self.assertEqual(len(self.answers), 1024)
        owners = {r['address']: r['owner_under_rules'] for r in self.rows}
        for address, owner in {'0x25eb8a0': 'orderbook', '0x44dca90': 'orderbook', '0x51adb90': 'orderbook', '0x2420800': 'assets', '0x46ddef0': 'assets',
                               '0x50d9040': 'assets', '0x180f630': 'action-wire', '0x53a7350': 'action-wire', '0x28bb280': 'vaults', '0x2773c30': 'assets'}.items():
            self.assertEqual(owners[address], owner, address)
        self.assertIn('0x25eb8a0: Relationships belongs to orderbook', self.errors({'owner_under_rules': 'vaults', 'change': 'keep'}, '0x25eb8a0'))
        self.assertIn('0x2773c30: effects.tsv says something else', self.errors({'strength': 'strong'}, '0x2773c30'))
        for change, text in (({'answer': 'no'}, 'the answer is not no'), ({'strength': 'weak'}, 'R1, weak is no answer')):
            row = dict(next(r for r in self.answers if r['address'] == '0x1811cb0'), **change)
            self.assertEqual(check.check_tables([], {}, [], [], [row]), ['0x1811cb0: ' + text])
        row = dict(next(r for r in self.answers if r['address'] == '0x2155640'), answer='open')
        self.assertEqual(check.check_tables([], {}, [], [], [row]), ['0x2155640: open, but main does not stay'])
        types = [dict(t, published='no') if t['type'] == 'VoteGlobalVaultModification' else t for t in self.types]
        self.assertEqual(check.check_tables([], {}, types, self.ruled), ['VoteGlobalVaultModification: published is not no'])

    def round_three(self, address=None, **change):
        third = [dict(r, **change) if r['address'] == address else r for r in self.third]
        return check.check_round_three(third, self.rows, self.answers, self.types, self.groups)

    def test_round_three(self):
        self.assertEqual(self.round_three(), [])
        self.assertEqual(collections.Counter(r['answer'] for r in self.third), {'yes': 638, 'no': 222, 'open': 248})
        # What contradicts itself stays on main, for every body of the type.
        for name, count in (('ActionDelayer', 3), ('UsdcRouting', 3), ('SetUsdcRouting', 3)):
            self.assertEqual(sum(r['type'] == name and r['answer'] == 'open' for r in self.third), count, name)
        # One answer for every body of a type that was open or contradicted before.
        for name, answer, count in (('OrderTypeWire', ('orderbook', 'R1'), 31), ('SetBole', ('action-wire', 'R1'), 13)):
            rows = [r for r in self.third if r['type'] == name and (r['owner_under_rules'], r['rule']) == answer]
            self.assertEqual(len(rows), count, name)
            self.assertLessEqual({r['strength'] for r in self.third if r['type'] == name} - {'weak'}, {'strong', 'probable'})
        self.assertEqual({r['strength'] for r in self.third if r['type'] == 'OrderTypeWire'}, {'probable'})
        # The 341-byte bodies: three serve VaultSpotMode, the other 21 do not.
        group = next(g for g in ({r['address'] for r in self.groups if r['group'] == n} for n in {r['group'] for r in self.groups}) if '0x2861470' in g)
        self.assertEqual(len(group), 24)
        self.assertEqual({a for a in group if 'VaultSpotMode has no owner' in self.by[a]['evidence']}, {'0x2861470', '0x44403d0', '0x4d61060'})

    def test_ranking_and_state_carriers(self):
        types = {t['type']: (t['owner'], t['strength']) for t in self.types}
        # T2 before T3: a contradicting T3 makes the type probable, never strong.
        self.assertEqual({n: types[n] for n in ('SpotMeta', 'GrowthMode', 'OrderTypeWire')},
                         {'SpotMeta': ('assets', 'probable'), 'GrowthMode': ('assets', 'probable'), 'OrderTypeWire': ('orderbook', 'probable')})
        # A state carrier that holds the type directly silences T3, and a reviewed row of the table is no evidence.
        for name, owner in {'Hip3CrossMarginTradingMode': 'undecided', 'UserAbstraction': 'undecided', 'TwapTracker': 'undecided', 'LiquidationCounters': 'undecided',
                            'DelayedAction': 'undecided', 'ActionDelayer': 'undecided', 'ErrDurGuard': 'undecided', 'Outcome': 'undecided', 'TokenGenesis': 'risk'}.items():
            self.assertEqual(types[name][0], owner, name)
        # T3 against a reviewed row is not settled: these keep the owner of the row.
        self.assertEqual(types['DeployerState'][0], 'exchange')
        guards = [r for r in self.rows if 'ErrDurGuard' in r['evidence']]
        self.assertEqual((len(guards), {(r['rule'], r['strength'], r['change']) for r in guards}), (20, {('R7', 'weak', 'keep')}))

    def test_corrupted_rows_of_round_three_are_found(self):
        for address, change, text in (
                ('0x17fbdf0', {'strength': 'weak'}, 'a weak row changes an owner'),
                ('0x17fbdf0', {'owner_under_rules': 'vaults'}, 'ValueState belongs to l1-shared'),
                ('0x17fbdf0', {'answer': 'no'}, 'the answer is not no'),
                ('0x4497bc0', {'strength': 'weak'}, 'a weak row changes an owner'),
                ('0x4497bc0', {'owner_under_rules': 'action-wire', 'answer': 'no', 'change': 'keep'}, 'OrderTypeWire belongs to orderbook'),
                ('0x4497bc0', {'strength': 'strong'}, 'OrderTypeWire is only probable'),
                ('0x1bdd100', {'strength': 'probable'}, 'open, but main does not stay'),
                ('0x2868a20', {'owner_under_rules': 'vaults', 'answer': 'yes', 'change': 'move'}, 'effects.tsv says something else'),
                ('0x2155640', {'strength': 'strong'}, 'answers.tsv says something else')):
            self.assertIn(f'{address}: {text}', self.round_three(address, **change))
        one = [dict(r, owner_under_rules='vaults') for r in self.groups]
        self.assertEqual(len(check.check_round_three([], [], [], [], one)), 1)

    def test_answers_to_the_review(self):
        def owner(*addresses):
            return {(self.by[a]['owner_under_rules'], self.by[a]['rule']) for a in addresses}
        self.assertEqual(owner('0x2d1ee60', '0x38bcf50', '0x51882a0'), {('l1-shared', 'R1')})
        self.assertEqual(owner('0x4773b90'), {('transport', 'R1')})
        self.assertEqual(owner('0x529bdc0'), {('l1-shared', 'R7')})
        self.assertEqual(owner('0x293f140', '0x3d31450', '0x5aafb70', '0x293d950', '0x44f9e90', '0x4e0b9b0', '0x37bb6a0', '0x5674390', '0x2830170'),
                         {('foundation/vendored-crates', 'R2')})
        self.assertEqual({o for o, _ in owner('0x2db3010', '0x3cc73d0', '0x4dcd720', '0x3877970', '0x4fea6a0')}, {'foundation'})
        self.assertEqual(owner('0x1885960', '0x2a9f350', '0x2c8c360', '0x18a2700', '0x5637af0'), {('foundation/rust-core', 'R2')})
        self.assertEqual(owner('0x2bef4a0', '0x54cb650', '0x54cb960'), {('vaults', 'R4')})
        self.assertEqual(owner('0x2bdd3b0', '0x54a45a0', '0x54a4cb0', '0x2bddac0', '0x54a53c0', '0x54a6000', '0x5591200', '0x558f9e0'), {('exchange', 'R4')})
        self.assertEqual(owner('0x46dba10', '0x3694920'), {('vaults', 'R7')})
        self.assertEqual(owner('0x2bb52a0', '0x2bb7270', '0x2bb98a0', '0x548ebd0', '0x5491190', '0x2c62820', '0x55defd0', '0x55e16d0'), {('l1-shared', 'R5a')})
        self.assertEqual({r['strength'] for r in self.rows if r['rule'] in ('R5', 'R6', 'R7')}, {'weak'})

    def test_corrections_of_26_december(self):
        def answer(*addresses):
            return {tuple(self.by[a][k] for k in ('owner_under_rules', 'rule', 'strength', 'lead')) for a in addresses}
        # User is decided by keys or reader only, a caller is a lead, and a label names no base body.
        self.assertEqual(answer('0x4228a70', '0x53d4e10', '0x3bcb550', '0x3cec4e0'), {('staking', 'R7', 'weak', 'foundation')})
        self.assertEqual(answer('0x1833a90', '0x183d900', '0x48159e0'), {('foundation', 'R7', 'weak', 'staking')})
        self.assertNotIn('0x4228a70', {r['address'] for r in self.groups})
        # A wrapper of the limited Debug output is only equal if its formatter is.
        self.assertEqual(answer('0x2600210', '0x5829da0', '0x2600890', '0x41ca800', '0x5829ea0'), {('foundation', 'R3', 'strong', '-')})
        self.assertEqual(answer('0x2600490', '0x41ca500', '0x58297a0', '0x582a0a0'), {('foundation', 'R3', 'probable', '-')})
        self.assertEqual(answer('0x41ca200', '0x41ca400', '0x41caa00'), {('abci', 'R7', 'weak', 'foundation')})
        self.assertFalse([r['address'] for r in self.rows if r['evidence'].startswith('equal body to 0x14ce4e0')])
        # One answer for one body with other numbers, and a text that names no single type is never strong.
        self.assertEqual(answer('0x3c6d040', '0x2db3010'), {('foundation', 'R7', 'weak', '-')})
        self.assertEqual(answer('0x28690c0', '0x3bd0d20', '0x59fe520'), {('assets', 'R1', 'probable', '-')})
        self.assertEqual(answer('0x2c7cd20', '0x1e9aec0'), {('staking', 'R1', 'probable', '-')})
        # Not one-key writers, and not drop glue.
        self.assertEqual(answer('0x282fc30', '0x520cd30'), {('staking', 'R7', 'weak', '-'), ('abci', 'R7', 'weak', '-')})  # Address has no owner by evidence
        self.assertEqual(answer('0x28b53c0', '0x4d7d8b0'), {('exchange', 'R1', 'probable', '-')})
        self.assertEqual(answer('0x29f5610'), {('undecided', 'R7', 'weak', '-')})
        self.assertEqual({r['strength'] for r in self.rows if 'HashHardQuorum' in r['evidence']}, {'strong'})
        self.assertEqual({r['strength'] for r in self.rows if 'derive text names Side (' in r['evidence']}, {'weak'})
        self.assertEqual({r['strength'] for r in self.rows if 'its callees reach' in r['evidence']}, {'probable'})

    def test_glue_argument_exemption_is_only_the_zeroing_idiom(self):
        # glue_error imports capstone.x86; stub it so the test runs without the target or capstone.
        cap, x86 = types.ModuleType('capstone'), types.ModuleType('capstone.x86')
        x86.X86_OP_MEM, x86.X86_OP_REG = 3, 1
        x86.X86_REG_RSP, x86.X86_REG_RBP, x86.X86_REG_RIP = 100, 101, 102
        cap.x86 = x86
        names = {1: 'rbx', 2: 'rax', 3: 'rdx', 4: 'edx', 100: 'rsp'}

        class Op:
            def __init__(self, reg=None):
                self.type = x86.X86_OP_REG if reg else 2  # immediate
                self.reg = reg
                self.mem = types.SimpleNamespace(base=0, disp=0)

        class Insn:
            def __init__(self, mnemonic, reads, writes, operands=()):
                self.mnemonic, self._reads, self._writes = mnemonic, reads, writes
                self.operands, self.address, self.size = list(operands), 0, 1

            def regs_access(self):
                return self._reads, self._writes

            def reg_name(self, reg):
                return names[reg]

        class Md:
            def __init__(self, insns):
                self.insns = insns

            def disasm(self, body, va):
                return self.insns

        saved = {k: sys.modules.get(k) for k in ('capstone', 'capstone.x86')}
        sys.modules['capstone'], sys.modules['capstone.x86'] = cap, x86
        try:
            # Saving or adjusting a third argument is reading it, whatever the mnemonic.
            for insns in ([Insn('push', [3], [100], [Op(3)])],
                          [Insn('sub', [3], [3], [Op(3), Op()])],
                          [Insn('xor', [3, 2], [3], [Op(3), Op(2)])]):
                self.assertEqual(check.glue_error(Md(insns), b'\x90', 0), 'reads the argument rdx')
            # The zeroing idiom and a write before the read are not argument reads.
            for insns in ([Insn('xor', [4], [4], [Op(4), Op(4)]), Insn('mov', [3], [2], [Op(2), Op(3)])],
                          [Insn('mov', [2], [4], [Op(4), Op(2)]), Insn('mov', [3], [2], [Op(2), Op(3)])]):
                self.assertEqual(check.glue_error(Md(insns), b'\x90', 0), '')
        finally:
            for key, value in saved.items():
                if value is None:
                    sys.modules.pop(key, None)
                else:
                    sys.modules[key] = value

    @unittest.skipUnless(check.TARGET.exists(), 'node #115 is not here')
    def test_target(self):
        some = [r for i, r in enumerate(self.rows) if i % 40 == 0 or r['rule'] == 'R5a']
        self.assertEqual(check.check_target(some, self.travel, self.answers[::10], self.third[::4]), [])
        wrong = [dict(self.by['0x2db3010'], rule='R2', owner_under_rules=check.CORE, evidence='drop glue by the body'),
                 dict(self.by['0x2bb7270'], evidence='l1/src/oracle.rs:1'), dict(self.by['0x529bdc0'], body='0' * 12)]
        self.assertEqual(len(check.check_target(wrong, {})), 3)
        by = {r['address']: r for r in self.third}
        text, array = by['0x18040a0'], by['0x25d03a0']
        image = check.Image(check.TARGET)
        self.assertEqual(check.shown(image, [text, array]), [])
        wrong = [dict(text, shows='text:PerpMeta'), dict(array, shows=array['shows'].replace('limit', 'limes')), dict(array, shows='array:0x643f188=D,E')]
        self.assertEqual(len(check.shown(image, wrong)), 3)


if __name__ == '__main__':
    unittest.main()
