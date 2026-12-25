"""Static target-grounded positive-path evidence; no execution/emulation of hl-node."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import priority_prefix_static as subject
from elf_index import sections


class PriorityPrefixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subject.TARGET.is_file() or subject.TARGET.stat().st_size != 105896032:
            raise unittest.SkipTest('materialized node115 required')
        cls.data=subject.TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest()!=subject.SHA:
            raise ValueError('wrong node115 fixture')
        cls.secs=sections(cls.data)
        cls.report=subject.analyze(cls.data)

    def offset(self,va):
        s=next(s for s in self.secs if s['type']!=8 and s['address']<=va<s['address']+s['size'])
        return s['offset']+va-s['address']

    def mutate(self,va,value=None):
        changed=bytearray(self.data)
        off=self.offset(va)
        changed[off]=changed[off]^1 if value is None else value
        return changed

    def test_numeric_certificate_prefix_exact(self):
        class Prefix(bytes):
            pass
        gates=subject.numeric_certificate(bytes(0xBC))
        self.assertEqual([g['accepted_u8'] for g in gates],[[0],[0]])
        for prefix in (bytearray(0xBC),Prefix(bytes(0xBC)),[0]*0xBC,bytes(0x10)):
            with self.assertRaisesRegex(ValueError,'exact bytes prefix'):
                subject.numeric_certificate(prefix)

    def test_transfer_certificate_prefix_exact(self):
        class Prefix(bytes):
            pass
        prefix=bytearray(subject.PREFIX_SIZE)
        for site,(opcode,_) in subject.BRANCHES.items():
            prefix[site]=0x0f;prefix[site+1]=opcode
        prefix[0x164]=0xe9
        self.assertEqual(subject.transfer_certificate(bytes(prefix))[0x164],subject.PREFIX_SIZE)
        for bad in (prefix,Prefix(bytes(prefix)),bytes(prefix[:0x130])):
            with self.assertRaisesRegex(ValueError,'exact bytes prefix'):
                subject.transfer_certificate(bad)

    def test_native_regeneration_and_packet(self):
        self.assertEqual(self.report,json.loads((subject.PACKET/'records.json').read_text()))
        self.assertEqual(sum(x['bytes'] for x in self.report['owners']),3513)
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)
            subject.generate(subject.TARGET,out)
            for p in out.iterdir():
                self.assertEqual(p.read_bytes(),(subject.PACKET/p.name).read_bytes(),p.name)

    def test_two_extracted_numeric_predicates_cover_every_unsigned_byte(self):
        prefix=subject.read(self.data,subject.OWNERS[0][0],subject.PREFIX_SIZE)[1]
        for gate in subject.numeric_certificate(prefix):
            self.assertEqual(gate['accepted_u8'],list(range(256)))
            self.assertEqual((gate['addend'],gate['shift'],gate['threshold']),('0xfff0000000000000',53,1023))
        # Numeric conversion is exact: all these integer values fit binary64.
        for value in range(256):
            self.assertEqual(int(struct.unpack('<d',struct.pack('<d',value))[0]),value)
        self.assertEqual(self.report['number_of_three_u8_value_combinations'],16777216)
        self.assertEqual(self.report['calls_on_certified_path'],0)

    def test_real_semantic_counterfactuals(self):
        for relative in [0x65,0xb8]:
            start=subject.OWNERS[0][0]
            changed=bytearray(self.data)
            struct.pack_into('<I',changed,self.offset(start+relative),0)
            prefix=subject.read(changed,start,subject.PREFIX_SIZE)[1]
            gate=subject.numeric_certificate(prefix)[0 if relative==0x65 else 1]
            self.assertEqual(gate['accepted_u8'],[0])
            with self.assertRaisesRegex(ValueError,'numeric gate'):
                subject.analyze(changed)
        start=subject.OWNERS[0][0]
        changed=self.mutate(start+0x165,0xf6)  # actual JMP destination epilogue+1
        prefix=subject.read(changed,start,subject.PREFIX_SIZE)[1]
        self.assertEqual(subject.transfer_certificate(prefix)[0x164],0x25f)
        with self.assertRaisesRegex(ValueError,'destination'):
            subject.analyze(changed)

    def test_real_dataflow_boundary_and_state_controls_all_three_owners(self):
        for start,_,_ in subject.OWNERS:
            # Cursor/counter writes, float conversion, default tags, output
            # destinations and epilogue: actual operands, not unrelated bytes.
            for relative in [0x29,0x4a,0x4f,0xa4,0xe0,0x10a,0x10e,0x11f,0x137,0x142,0x153,0x162,0x25f]:
                with self.subTest(start=hex(start),relative=hex(relative)):
                    with self.assertRaisesRegex(ValueError,'dataflow|epilogue|opcode|destination|numeric'):
                        subject.analyze(self.mutate(start+relative))

    def test_real_relocations_fde_bounds_and_diagnostic_xrefs(self):
        sec=next(s for s in self.secs if s['name']=='.rela.dyn')
        rels={struct.unpack_from('<Q',self.data,p)[0]:p for p in range(sec['offset'],sec['offset']+sec['size'],24)}
        for (start,_,slot),owner in zip(subject.OWNERS,self.report['owners']):
            changed=bytearray(self.data)
            changed[rels[slot]+16]^=1
            with self.assertRaisesRegex(ValueError,'diagnostic'):
                subject.analyze(changed)
            with self.assertRaisesRegex(ValueError,'LEA'):
                subject.analyze(self.mutate(start+0x16d+3))
            fde=int(owner['frames']['fde']['va'],16)
            with self.assertRaisesRegex(ValueError,'FDE'):
                subject.analyze(self.mutate(fde+12))

    def test_duplicate_relocation_record_is_not_shadowed(self):
        # Rewrite an earlier .rela.dyn record onto a checked
        # diagnostic slot with a bogus addend: the genuine later
        # record shadowed it in the rels dict, so the slot still
        # certified as uniquely bound.
        sec=next(s for s in self.secs if s['name']=='.rela.dyn')
        records=[(struct.unpack_from('<Q',self.data,p)[0],p) for p in range(sec['offset'],sec['offset']+sec['size'],24)]
        slot=subject.OWNERS[0][2]
        slot_pos=next(p for a,p in records if a==slot)
        checked={owner[2] for owner in subject.OWNERS}
        earlier=next(p for a,p in records if p<slot_pos and a not in checked)
        changed=bytearray(self.data)
        struct.pack_into('<Q',changed,earlier,slot)
        struct.pack_into('<q',changed,earlier+16,-1)
        with self.assertRaisesRegex(ValueError,'duplicate relocation'):
            subject.analyze(changed)

    def test_public_identity_gate_precedes_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);p=root/'changed';out=root/'out'
            p.write_bytes(self.mutate(subject.OWNERS[0][0]+0x65))
            for source in [p,subject.ROOT/'artifacts/visor/captured/hl-visor']:
                with self.assertRaisesRegex(ValueError,'pinned node115'):
                    subject.generate(source,out)
            p.write_bytes(self.data[:4096])
            with self.assertRaisesRegex(ValueError,'pinned node115'):
                subject.generate(p,out)
            self.assertFalse(out.exists())

import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


def _load_read():
    # Extract read by AST with its section lookup stubbed: importing
    # the verifier may run it against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "priority_prefix_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "read"]
    assert len(nodes) == 1
    ns = {"struct": _struct,
          "sections": lambda data: [{"type": 1, "address": 0, "offset": 0,
                                     "size": 0x100, "name": ".text"}],
          "va2off": lambda data, va: va,
          "require": lambda c, msg: (_ for _ in ()).throw(ValueError(msg)) if not c else None,
          "parse_loads": lambda data: [(0, 0, 0x100)],
          "hx": lambda v: "0x%x" % v}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "priority_prefix_static.py", "exec"), ns)
    return ns


class ReadExactTests(_ut.TestCase):
    def test_read_exact(self):
        ns = _load_read()
        for args in [(memoryview(b"\x01\x02\x03\x04"), 0, 2),
                     (_B(b"\x01\x02\x03\x04"), 0, 2),
                     (b"\x01\x02\x03\x04", True, 2),
                     (b"\x01\x02\x03\x04", 0, True)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["read"](*args)
        ns["read"](b"\x01\x02\x03\x04", 0, 2)


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'priority_prefix_static_alias_subject',
            root_dir / 'tools' / 'priority_prefix_static.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'records.json')
                else:
                    os.symlink(binary, output / 'records.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('records.json',))
            self.assertFalse(plain.exists())

