import collections
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def table(name):
    return list(csv.DictReader(io.StringIO((PACKET / name).read_text()), delimiter='\t'))


def packet_module(name):
    """A module of the packet. Its imports of sibling modules must not leak: other packets also have an owners.py."""
    spec = importlib.util.spec_from_file_location('function_owners_' + name, PACKET / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    before = {n: sys.modules.pop(n) for n in ('decode', 'features', 'labels') if n in sys.modules}
    path = list(sys.path)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = path
        for n in ('decode', 'features', 'labels'):
            sys.modules.pop(n, None)
        sys.modules.update(before)
    return module


class SysrootImpls(unittest.TestCase):
    """`<A as B>` belongs to the crate that can hold the impl. The labels are registered windows of node #115."""

    @classmethod
    def setUpClass(cls):
        cls.labels = packet_module('labels')

    def crate(self, label):
        return self.labels.symbol_crate(label)[0]

    def test_impl_on_a_later_sysroot_type(self):
        for label, crate in (
                ('<alloc::vec::Vec<T, A> as core::ops::drop::Drop>::drop (0x2325240): 2 of 4 references agree', 'alloc'),
                ('rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::iterator::Iterator>::next', 'alloc'),
                ('tokio 1.53.1 _ZN72_$LT$alloc..sync..Weak$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop', 'alloc'),
                ('<std::process::ExitStatus as core::fmt::Debug>::fmt (0x5ca6250)', 'std'),
                ('<alloc::string::String as std::io::Read>::read', 'std')):
            self.assertEqual(self.crate(label), crate, label)

    def test_what_stays_with_the_trait_or_core(self):
        for label in (
                'constants CGU core::ptr::drop_in_place::<alloc::vec::Vec<u8>>',
                '<&std::sys::process::unix::unix::ExitStatus as core::fmt::Debug>::fmt (0x5ca6880)',
                '<std::sys::backtrace::_print_fmt::{closure#1} as core::ops::function::FnOnce<(&std::backtrace_rs::backtrace::Frame,)>>'
                '::call_once::{shim:vtable#0} (0x5c824e0)',
                '_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h0123456789abcdefE'):
            self.assertEqual(self.crate(label), 'core', label)

    def test_a_dependency_keeps_the_impls_of_its_types(self):
        self.assertEqual(self.crate('<tokio::sync::mpsc::Sender<T> as core::ops::drop::Drop>::drop'), 'tokio')
        self.assertEqual(self.crate('<core::option::Option<T> as serde_core::de::Deserialize>::deserialize'), 'serde_core')

    def test_provided_method_and_impl_of_the_same_trait_in_v0(self):
        provided = '_RNvYNtNtCslNYArtu3iFV_5alloc6string6StringNtNtCsgEmfK2I1SDS_4core3fmt5Write9write_fmtCsjrHSEGnQ3l9_3std'  # 0x5cad2b0
        implemented = provided.replace('_RNvY', '_RNvXs_NtCslNYArtu3iFV_5alloc6string')
        self.assertEqual(self.crate(provided), 'core')
        self.assertEqual(self.crate(implemented), 'alloc')
        # the trait is a back reference, and the self type holds another crate root (0x5cad560, 0x5cad750)
        self.assertEqual(self.crate('_RNvYNtNtNtNtCsjrHSEGnQ3l9_3std3sys5stdio4unix6StderrNtNtBa_2io5Write9write_fmtBa_'), 'std')
        self.assertEqual(self.crate('_RNvYNvNtNtNtCsjrHSEGnQ3l9_3std3sys2fs4unix6unlinkINtNtNtCsgEmfK2I1SDS_4core3ops8function2FnTRNtNtNtBS_3ffi5c_str4CStrEE4callBa_'), 'core')

    def test_cut_or_malformed_symbols_give_no_v0_answer(self):
        whole = '_RNvYNtNtCslNYArtu3iFV_5alloc6string6StringNtNtCsgEmfK2I1SDS_4core3fmt5Write9write_fmtCsjrHSEGnQ3l9_3std'
        for n in range(3, whole.index('4core') + 5):
            self.assertIsNone(self.labels.V0(whole[:n]).defining(), whole[:n])
        for bad in ('_RNvB2_1a', '_RB_', '_RNvB_1a', '_RNvYB', '_RNv9'):
            self.assertIsNone(self.labels.V0(bad).defining(), bad)

    def test_the_old_rule_fails_these_checks(self):
        module = packet_module('labels')
        module.defining_crate = lambda a, b, *_: a if a and a not in module.SYSROOT else b or a
        self.assertEqual(module.symbol_crate('<alloc::vec::Vec<T, A> as core::ops::drop::Drop>::drop')[0], 'core')


class FunctionOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / 'summary.json').read_text())
        packed = (PACKET / 'owners.tsv.gz').read_bytes()
        if packed.startswith(b'version https://git-lfs'):
            raise unittest.SkipTest('owners.tsv.gz is a Git LFS pointer; run git lfs pull')
        cls.stored = {r['start_va']: r for r in csv.DictReader(io.StringIO(gzip.decompress(packed).decode()), delimiter='\t')}
        cls.labels, owners = packet_module('labels'), packet_module('owners')
        text = owners.stored('owners.tsv')
        cls.rows = list(csv.DictReader(io.StringIO(text), delimiter='\t'))
        cls.by = {r['start_va']: r for r in cls.rows}

    def test_every_function_has_one_row_and_a_reason(self):
        starts = [int(r['start_va'], 16) for r in self.rows]
        self.assertEqual(len(set(starts)), 135313)
        self.assertEqual(sum(int(r['size']) for r in self.rows), 82661417)
        components = {'component:' + c['id'] for c in json.loads((ROOT / 'research/components.json').read_text())['components']}
        for r in self.rows:
            self.assertEqual(int(r['end_va'], 16) - int(r['start_va'], 16), int(r['size']))
            self.assertTrue(r['evidence'])
            self.assertEqual(r['class'] == 'unknown', not r['owner'])
            if r['owner'].startswith('component:'):
                self.assertIn(r['owner'], components)
            elif r['owner']:
                self.assertIn(r['owner'].split(':')[0], ('crate', 'sysroot', 'native'))

    def test_totals_follow_from_the_rows(self):
        rules = collections.defaultdict(lambda: [0, 0, 0, 0])
        for r in self.rows:
            v, size = rules[f"{r['class']} {r['rule']}"], int(r['size'])
            v[0] += 1
            v[1] += size
            v[2] += r['compared'] == '0'
            v[3] += size * (r['compared'] == '0')
        self.assertEqual(dict(rules), self.summary['rules'])
        for r in table('per-owner.tsv'):
            mine = [x for x in self.rows if (x['owner'] or 'unknown') == r['owner']] if r['owner'].startswith('component:') else None
            if mine is not None:
                self.assertEqual(sum(x['class'] == 'proved' for x in mine), int(r['proved_functions']))
                self.assertEqual(sum(int(x['size']) for x in mine if x['class'] != 'proved'), int(r['other_bytes']))

    def test_derived_tables_agree_with_the_rows(self):
        dex = table('dex-registry-inventory.tsv')
        self.assertEqual({r['start_va'] for r in dex}, {r['start_va'] for r in self.rows if r['owner'] == 'component:dex-registry'})
        double = table('double-claims.tsv')
        self.assertEqual({r['start_va'] for r in double}, {r['start_va'] for r in self.rows if ' ' in r['inventories']})
        self.assertEqual(dict(collections.Counter(r['state'] for r in double)), self.summary['double_claims'])
        for r in double:
            self.assertEqual(r['state'].startswith('settled'), self.by[r['start_va']]['class'] == 'proved')
        moves = table('proposed-moves.tsv')
        self.assertEqual(dict(collections.Counter(r['kind'] for r in moves)), self.summary['moves'])
        self.assertEqual(len({r['window_id'] for r in moves}), len(moves))
        for r in moves:
            self.assertTrue(r['dependency'] or r['proposed_owner'] != 'component:' + r['component'])

    def test_unsettled_types_never_prove(self):
        types = {r['type']: r for r in table('type-owners.tsv')}
        for r in self.rows:
            if r['rule'] == 'own-type':
                self.assertNotRegex(r['evidence'], r'\((split|pattern|layer|payload-part|ambiguous|none)\)')
            if r['rule'] == 'type-unsettled':
                self.assertEqual(r['class'], 'lead')
        self.assertEqual(types['RawSignatureTracker']['owner'], 'component:l1-shared')

    def test_action_payloads_sit_under_the_action_decoder(self):
        types = {r['type']: r for r in table('type-owners.tsv')}
        evidence = table('payload-evidence.tsv')
        self.assertEqual({r['type'] for r in evidence}, {t for t, r in types.items() if r['basis'] in ('payload', 'payload-part')})
        direct = [r for r in evidence if r['result'] == 'payload']
        self.assertEqual(len(direct), 79)
        for r in direct:
            self.assertEqual(r['nearest_type_naming_callers'], 'DelayedAction+MultiSigPayload')
            self.assertEqual(types[r['type']]['owner'], 'component:action-wire')
            self.assertNotIn(r['basis_before'], ('file', 'path'))
        dispatch = collections.Counter(c for r in direct for c in r['direct_callers_of_decoders'].split())
        self.assertEqual(sum(n == 74 for n in dispatch.values()), 13)
        self.assertEqual(dispatch['0x2bd6140'], 74)  # registered as "Deserialize for Action"
        self.assertEqual(types['DelayedActionId']['basis'], 'split')

    def test_label_review_and_second_move_review(self):
        moves = [r for r in table('proposed-moves.tsv') if r['kind'] == 'label and component disagree']
        review = table('label-review.tsv')
        self.assertEqual([r['window_id'] for r in review], [r['window_id'] for r in moves])
        self.assertEqual(collections.Counter(r['code_evidence'] for r in review),
                         {'nothing in the code names a type': 268, 'name table of the type': 6})
        verdicts = table('move-review-2.tsv')
        self.assertEqual(collections.Counter(r['verdict'] for r in verdicts), {'moved': 189, 'kept': 6})
        moved = {}
        for r in table('moved-windows.tsv'):
            moved.setdefault(r['window_id'], r)  # the first move is the reviewed one; a later one is appended
        for r in verdicts:
            if r['verdict'] == 'moved':
                self.assertEqual('component:' + moved[r['window_id']]['new_component'], r['owner'])

    def test_patch_moves_sysroot_rows_and_drops_out_of_scope_serialization(self):
        patch = table("owners-patch.tsv")
        sysroot_patch = [r for r in patch if self.stored[r["start_va"]]["inventories"] == r["inventories"]]
        scope_patch = [r for r in patch if self.stored[r["start_va"]]["inventories"] != r["inventories"]]
        before_sys = [self.stored[r["start_va"]] for r in sysroot_patch]
        self.assertEqual((len(sysroot_patch), sum(int(r["size"]) for r in sysroot_patch)), (2576, 1160699))
        self.assertEqual(sum(a["owner"] != b["owner"] for a, b in zip(before_sys, sysroot_patch)), 2405)
        pairs = collections.Counter((a["owner"], b["owner"]) for a, b in zip(before_sys, sysroot_patch) if a["rule"] == b["rule"] == "registered-symbol")
        self.assertEqual(pairs, {("sysroot:core", "sysroot:alloc"): 2221, ("sysroot:core", "sysroot:std"): 59, ("sysroot:alloc", "sysroot:core"): 49,
                                 ("sysroot:std", "sysroot:core"): 23, ("sysroot:rustc_demangle", "sysroot:core"): 1, ("sysroot:alloc", "sysroot:std"): 1})
        for a, b in zip(before_sys, sysroot_patch):
            self.assertNotEqual(a, b)
            self.assertEqual([a[k] for k in ("end_va", "size", "compared", "registered_as", "inventories")], [b[k] for k in ("end_va", "size", "compared", "registered_as", "inventories")])
            self.assertFalse(b["owner"].startswith("component:"))
        self.assertEqual({r["start_va"] for r in sysroot_patch} & {"0x4234520", "0x4e62420"}, set())  # symbols cut inside the self type
        self.assertEqual(len(scope_patch), 34)
        for b in scope_patch:
            a = self.stored[b["start_va"]]
            old_invs = a["inventories"].split()
            new_invs = b["inventories"].split()
            self.assertIn("serialization", old_invs)
            self.assertEqual([x for x in old_invs if x != "serialization"], new_invs)
            self.assertEqual([a[k] for k in ("end_va", "size", "compared", "class", "owner", "rule")],
                             [b[k] for k in ("end_va", "size", "compared", "class", "owner", "rule")])
        ser_inv = ROOT / "research/work-items/RE-005-node115-serialization-mapped-inventory/inventory.tsv"
        out_of_scope = {r["start_va"] for r in csv.DictReader(io.StringIO(ser_inv.read_text()), delimiter="\t")
                        if r.get("scope") and r["scope"] != "serialization"}
        self.assertEqual(len(out_of_scope), 34)
        rows_by_va = {r["start_va"]: r for r in self.rows}
        for va in out_of_scope:
            self.assertNotIn("serialization", rows_by_va[va]["inventories"].split(), va)
        self.assertEqual(len(table("double-claims.tsv")), 606)

    def test_promoted_functions_were_registered_as_btree_code(self):
        promoted = table('blind-promoted.tsv')
        self.assertEqual({r['start_va'] for r in promoted}, {
            r['start_va'] for r in self.rows if r['class'] == 'proved' and r['compared'] == '0' and self.stored[r['start_va']]['class'] != 'proved'})
        since = [r for r in promoted if r['owner_since']]
        self.assertEqual((len(promoted), len(since)), (160, 105))
        self.assertEqual(collections.Counter(r['owner_since'] for r in since), {'sysroot:alloc': 98, 'crate:bytes': 6, 'component:action-wire': 1})
        unnamed = [r['start_va'] for r in since if not re.search(r'(?i)btree|b-tree|NodeRef|bulk_push|insert_recursing', r['label_since'])]
        self.assertEqual(unnamed, ['0x4cc5e00', '0x4d058c0'])  # copies of 0x1ce0aa0 and 0x1d089d0, which do name one

    def test_rejected_rules_assign_nothing(self):
        self.assertFalse({r['rule'] for r in self.rows} & {'type-table', 'derived-part'})
        for name in ('type-table (not used)', 'derived-part (not used)'):
            h = self.summary['hold_out'][name]
            self.assertLess(h['first_party_same_owner'], .5 * h['first_party'])

    def test_manifest(self):
        listed = dict(reversed(line.split('  ')) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-function-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'abci-lead-moves.log', 'abci_moves.py', 'agreed-vaults-moves.tsv', 'agreed_vaults_moves.py', 'blind-promoted.tsv', 'blind.py', 'blind.tsv', 'bridge-lead-moves.log', 'bridge_moves.py', 'decode.py', 'dex-registry-inventory.tsv', 'double-claims.tsv', 'exchange-lead-moves.log', 'exchange_moves.py', 'features.py', 'gaps.tsv', 'info-api-lead-moves.log', 'info_api_moves.py', 'l1-shared-lead-moves.log', 'l1_shared_moves.py', 'label-review.tsv', 'label_review.py', 'labels.py', 'largest.tsv', 'move-review-2.tsv', 'move-review.tsv', 'moved-windows.tsv', 'moved.py', 'node-runtime-lead-moves.log', 'node_runtime_moves.py', 'offline.log', 'orderbook-lead-moves.log', 'orderbook_moves.py', 'owners-patch.tsv', 'owners.py', 'owners.tsv.gz', 'payload-evidence.tsv', 'per-owner.tsv', 'proposed-moves.tsv', 'risk-lead-moves.log', 'risk_moves.py', 'slice1-dep-conflicts.tsv', 'slice1-drop-glue.tsv', 'slice1-lower-double-claims.tsv', 'slice1-lower-owners.log', 'slice1-lower-registered-unknowns.tsv', 'slice1-lower-summary.json', 'slice1-lower-unregistered-unknowns.tsv', 'slice1-other-component.tsv', 'slice1-settlements.log', 'slice1-type-settlements.tsv', 'slice1_lower_owners.py', 'slice1_settlements.py', 'storage-lead-moves.log', 'storage_moves.py', 'summary.json', 'suspects.py', 'suspects.tsv', 'tag-moves.tsv', 'tag_moves.py', 'tracker-serializers.tsv', 'transport-lead-moves.log', 'type-owners.tsv', 'type-rulings.tsv', 'type_table.py'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'target binary is not present')
    def test_target_bytes_support_the_named_findings(self):
        sys.path.insert(0, str(PACKET))
        try:
            import decode
        finally:
            sys.path.remove(str(PACKET))
        image = decode.Image()
        bodies = []
        for start in (0x2bac580, 0x5479010, 0x44643f0):
            r = self.by[f'{start:#x}']
            bodies.append(image.read('.text', start, int(r['size'])))
        self.assertEqual({len(b) for b in bodies}, {969})
        for other in bodies[1:]:  # the same body apart from displacements
            self.assertLess(sum(a != b for a, b in zip(bodies[0], other)), 97)
        extents = {(a, b) for a, b, *_ in decode.extents()}
        for r in self.rows[::500]:
            self.assertIn((int(r['start_va'], 16), int(r['end_va'], 16)), extents)
        trackers = table('tracker-serializers.tsv')
        self.assertEqual(len(trackers), 60)
        self.assertIn('0x28a6990', {r['start_va'] for r in trackers})


if __name__ == '__main__':
    unittest.main()
