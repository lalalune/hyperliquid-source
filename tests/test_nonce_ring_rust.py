"""Target identity, valid-ring assumptions and an actual compiled Rust comparison."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import nonce_ring_rust as tool

RUSTC=os.environ.get('HYPERLIQUID_NONCE_RING_RUSTC')
LIVE_RUSTC=os.environ.get('HYPERLIQUID_NONCE_RING_RUSTC_195')
DECODER=importlib.util.find_spec('capstone') is not None

class NonceRingRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=tool.native.TARGET.read_bytes()
        cls.original,cls.parameters=tool.bind_native(cls.data)

    def directory(self):
        root=Path(__file__).resolve().parents[1]/'work/nonce-ring-rust-tests'
        root.mkdir(parents=True,exist_ok=True)
        return Path(tempfile.mkdtemp(prefix='case-',dir=root))

    def test_pinned_target_and_all_five_native_predicates(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(),tool.native.SHA)
        self.assertEqual(len(self.original['owners']),5)
        for entry in tool.native.BRANCHES:
            self.assertEqual(tool.native.parameters(self.data,entry),[0x72,0x72])
        with self.assertRaisesRegex(ValueError,'identity'):tool.bind_native(self.data[:-1])

    def test_native_wrap_boundary_and_unsigned_equality(self):
        p=self.parameters;ordered=tool.native.ordered
        self.assertTrue(ordered(p,[],0,0))
        self.assertTrue(ordered(p,[9],0,1))
        self.assertTrue(ordered(p,[3,4,1,2],2,4))
        self.assertFalse(ordered(p,[0,1],1,2))
        self.assertFalse(ordered(p,[7,7],0,2))
        self.assertTrue(ordered(p,[0x7fffffffffffffff,0x8000000000000000],0,2))
        self.assertFalse(ordered(p,[0xffffffffffffffff,0],0,2))
        self.assertIn((1,1,0),tool.native.obligations(2,1,2))

    def test_invalid_metadata_and_non_u64_values_never_reach_unsafe_code(self):
        # Validation is the harness's synthetic-input boundary, not a claim
        # that the original native providers reject malformed metadata.
        class EqMeta(type):
            def __eq__(cls,other):return True
            __hash__=type.__hash__
        class ForeignValues(metaclass=EqMeta):
            def __len__(self):return 2
            def __iter__(self):return iter((1,2))
        for values,head,count in (([],1,0),([1],0,2),([1],-1,1),([1],0,-1),(ForeignValues(),0,2),
                                  ([True],0,1),([-1],0,1),([1<<64],0,1),([1],True,1),
                                  (b'\x01\x02',0,2),({1:'a',2:'b'},0,2),({1,2},0,2)):
            with self.assertRaises(ValueError):tool.evaluate(None,values,head,count)

        with self.assertRaises(ValueError):tool.evaluate(None,[1,2],0,2,8)

    def test_own_object_entry_rejects_capture_and_malformed_inputs(self):
        with self.assertRaises(ValueError):tool.own_machine(tool.native.TARGET)
        # A dispatch spy proves rejection without ever executing the capture.
        with patch.object(tool.subprocess,'run',side_effect=AssertionError('No captured program dispatch')):
            with self.assertRaisesRegex(ValueError,'Captured artifact'):
                tool.verify(tool.native.TARGET,self.directory()/'forbidden-compiler')
        root=self.directory()
        for index,data in enumerate((b'',b'not ELF',b'\x7fELF\x01\x01'+bytes(80))):
            path=root/f'bad-{index}.o';path.write_bytes(data)
            with self.assertRaises(ValueError):tool.own_machine(path)
        with self.assertRaises(tool.engine.Unmodelled):tool.NoExternalMemory().read(0x1234,8)

    def test_retained_actual_provenance_and_measured_limits(self):
        r=json.loads((tool.PACKET/'migration-validation.json').read_bytes())
        self.assertEqual(r['target_sha256'],tool.native.SHA)
        self.assertEqual(r['native_spec_sha256'],tool.native.SPEC_SHA)
        self.assertEqual(r['mismatches'],0)
        self.assertEqual(r['evaluation_counts'],{'exhaustive':14161,'layouts':47872,'unaligned':5784})
        self.assertFalse(r['captured_binary_executed'])
        self.assertFalse(r['target_code_identity_measured'])
        self.assertTrue(r['unset_storage_rejected'])
        self.assertEqual(r['native_record'],self.original)
        self.assertEqual(hashlib.sha256((tool.PACKET/'migration-validation.json').read_bytes()).hexdigest(),
                         '946c0380733aaf502841fa9d4f4f0b45fa0bcde0209cc604723d8d9410fcc65c')
        self.assertEqual(r['checker_source_sha256'],
                         'bc21f97b10843bf1ff7947300d556bb84230e7466f77471e338b13ee780e081a')
        live=json.loads((tool.PACKET/'live-validation.json').read_bytes())
        files,scalar=tool.measured_inputs()
        self.assertEqual(files['src/lib.rs'],scalar+tool.ARRAY_EXPORT)
        self.assertEqual(r['source_sha256'],{n:hashlib.sha256(scalar if n=='src/lib.rs' else files[n]).hexdigest()
                                             for n in ('Cargo.toml','Cargo.lock','src/lib.rs')})
        self.assertEqual(live['live_source_sha256'],{n:hashlib.sha256((tool.CRATE/n).read_bytes()).hexdigest()
                         for n in ('Cargo.toml','Cargo.lock','src/lib.rs','src/array_prefix.rs')})
        self.assertTrue(live['live_code_equal'] and live['live_object_reproducible'])
        # The original record keeps the digests of the binder and evaluator it ran
        # with; the live replay binds the current ones, checked below.
        for field in ('target_sha256','native_record','native_spec_sha256','source_sha256','compiler_flags',
                      'evaluation_counts','mismatches',
                      'own_bytes','own_instructions','own_code_sha256','own_object_reproducible',
                      'unset_storage_rejected','captured_binary_executed','target_code_identity_measured'):
            self.assertEqual(live[field],r[field],field)
        for old,new in zip(r['compiled_source_controls'],live['compiled_source_controls'],strict=True):
            for key in ('control','source_sha256','values','head','count','expected','actual','rejected'):
                self.assertEqual(old[key],new[key],key)
        for field,path in (('checker_source_sha256',tool.__file__),
                           ('native_binder_sha256',tool.native.__file__),
                           ('evaluator_source_sha256',tool.engine.__file__)):
            self.assertEqual(live[field],hashlib.sha256(Path(path).read_bytes()).hexdigest())

    def test_live_array_provider_binding(self):
        # Distinguish the newly exported header reader from the ring test.
        image=tool.engine.Image(self.data)
        self.assertEqual(hashlib.sha256(image.read(0x17ca720,3627)).hexdigest(),
                         '5be1129265989da40108af0fcafc5abed0c787c883bb42c526cf302b6a708011')
        table=0x49f898
        for marker,handler in ((0xdc,0x17cabe0),(0xdd,0x17cab58)):
            delta=int.from_bytes(image.read(table+4*marker,4),'little',signed=True)
            self.assertEqual(table+delta,handler)

    def test_measured_input_corruptions(self):
        files,_=tool.measured_inputs()
        root=self.directory()
        (root/'src').mkdir()
        for path,data in files.items():
            (root/path).write_bytes(data)
        with patch.object(tool,'CRATE',root):
            for path,changed in (('src/lib.rs',files['src/lib.rs'].replace(b'>=',b'>')),
                                 ('src/lib.rs',files['src/lib.rs']+b' '),
                                 ('src/array_prefix.rs',files['src/array_prefix.rs']+b' '),
                                 ('Cargo.toml',files['Cargo.toml']+b' '),
                                 ('Cargo.lock',files['Cargo.lock']+b' ')):
                with self.subTest(path=path):
                    (root/path).write_bytes(changed)
                    with self.assertRaises(ValueError):tool.measured_inputs()
                    (root/path).write_bytes(files[path])

    @unittest.skipUnless((RUSTC or LIVE_RUSTC) and DECODER,'explicit direct rustc and Capstone required; not a Rust pass')
    def test_actual_compilation_layouts_and_source_corruptions(self):
        import capstone
        self.assertIn(capstone.__version__,('5.0.6','5.0.7'))
        retained=json.loads((tool.PACKET/'migration-validation.json').read_bytes())
        live=json.loads((tool.PACKET/'live-validation.json').read_bytes())
        for compiler,is_live in ((RUSTC,False),(LIVE_RUSTC,True)):
            if not compiler:continue
            output=self.directory()/'comparison'
            actual=tool.verify(Path(compiler),output,live_195=is_live)
            for field in ('source_sha256','native_record','evaluation_counts','mismatches','own_code_sha256'):
                self.assertEqual(actual[field],retained[field])
            for field in ('checker_source_sha256','native_binder_sha256','evaluator_source_sha256',
                          'live_source_sha256','live_code_equal','live_object_reproducible'):
                self.assertEqual(actual[field],live[field])
            self.assertTrue(actual['own_object_reproducible'])
            self.assertEqual([c['control'] for c in actual['compiled_source_controls']],['equal','wrap','first_pair'])
            self.assertTrue(all(c['rejected'] for c in actual['compiled_source_controls']))
            full=output/'live/nonce-ring.o'
            with self.assertRaises(ValueError):tool.own_machine(full)
            _,body,_=tool.own_machine(output/'first/nonce-ring.o')
            with self.assertRaisesRegex(ValueError,'differ'):
                tool.check_live_section(full.read_bytes(),body[:-1])

if __name__=='__main__':unittest.main()
