"""Static constructor/conditional-CAS relation and actual operand controls."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import ip_permit_state_static as subject
from elf_index import sections


class IPPermitStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subject.TARGET.is_file() or subject.TARGET.stat().st_size!=105896032:
            raise unittest.SkipTest('materialized node115 required')
        cls.data=subject.TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest()!=subject.SHA:
            raise ValueError('wrong node115 capture')
        cls.secs=sections(cls.data);cls.report=subject.analyze(cls.data);cls.params=subject.parameters(cls.data)

    def offset(self,va):
        s=next(s for s in self.secs if s['type']!=8 and s['address']<=va<s['address']+s['size'])
        return s['offset']+va-s['address']

    def mutate(self,va,value=None):
        b=bytearray(self.data);o=self.offset(va);b[o]=b[o]^1 if value is None else value
        return b

    def test_native_regeneration_and_retained_records(self):
        self.assertEqual(self.report,json.loads((subject.PACKET/'records.json').read_text()))
        self.assertEqual((sum(x['bytes'] for x in self.report['owners']),sum(x['instructions'] for x in self.report['owners'])),(1811,356))
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory);subject.generate(subject.TARGET,out)
            for p in out.iterdir():self.assertEqual(p.read_bytes(),(subject.PACKET/p.name).read_bytes(),p.name)

    def test_guard_encoding_and_winning_step_boundary_relations(self):
        maximum=(1<<61)-1
        for n in [0,1,2,maximum-1,maximum]:
            self.assertTrue(subject.guard_passes(self.params,n))
            word=2*n
            self.assertEqual(word&1,0)
            self.assertLess(word,1<<62)
            kind,after=subject.attempt_projection(self.params,word)
            self.assertEqual((kind,after),('eligible',2*(n-1)) if n else ('empty-gate',0))
        for n in [maximum+1,1<<63,subject.U64]:self.assertFalse(subject.guard_passes(self.params,n))
        for word in [1,3,5,(1<<62)-1,subject.U64]:
            self.assertEqual(subject.attempt_projection(self.params,word),('flag-gate',word))
        for word in [2,4,(1<<62)-2,subject.U64-1]:
            kind,after=subject.attempt_projection(self.params,word)
            self.assertEqual(kind,'eligible');self.assertEqual(after&1,0)
            self.assertEqual((word>>1)-(after>>1),1)

    def test_real_shift_mask_threshold_and_step_counterfactuals(self):
        changed=self.mutate(0x4771101,62);p=subject.parameters(changed)
        self.assertFalse(subject.guard_passes(self.params,1<<61))
        self.assertTrue(subject.guard_passes(p,1<<61))
        with self.assertRaisesRegex(ValueError,'relation changed'):subject.analyze(changed)
        changed=self.mutate(0x4770f85,0xfc);p=subject.parameters(changed)
        self.assertEqual(subject.attempt_projection(self.params,4),('eligible',2))
        self.assertEqual(subject.attempt_projection(p,4),('eligible',0))
        with self.assertRaisesRegex(ValueError,'relation changed'):subject.analyze(changed)
        changed=self.mutate(0x4770f71,2);p=subject.parameters(changed)
        self.assertEqual(subject.attempt_projection(p,2)[0],'flag-gate')
        with self.assertRaisesRegex(ValueError,'relation changed'):subject.analyze(changed)
        changed=self.mutate(0x4770f7b,4);p=subject.parameters(changed)
        self.assertEqual(subject.attempt_projection(p,2)[0],'empty-gate')
        with self.assertRaisesRegex(ValueError,'relation changed'):subject.analyze(changed)

    def test_actual_guard_retry_init_output_and_followup_operands(self):
        for va in [0x4771103,0x4770f73,0x4770f7d,0x4770f8d]:
            with self.assertRaisesRegex(ValueError,'transfer'):subject.analyze(self.mutate(va))
        for va in [0x4770f65,0x4771148,0x4770f8b]:
            with self.assertRaisesRegex(ValueError,'relation'):subject.analyze(self.mutate(va))
        for va in [0x4771129,0x477112e,0x4771136,0x4770f53,0x4770fff,0x4771000,0x477103b,0x477104b,0x4771064]:
            with self.assertRaisesRegex(ValueError,'opcode|dataflow'):subject.analyze(self.mutate(va))
        for site in subject.DIRECT:
            with self.assertRaisesRegex(ValueError,'call changed'):subject.analyze(self.mutate(site+1))

    def test_real_source_code_relocations_and_fde_extents(self):
        sec=next(s for s in self.secs if s['name']=='.rela.dyn')
        offsets={struct.unpack_from('<Q',self.data,p)[0]:p for p in range(sec['offset'],sec['offset']+sec['size'],24)}
        for slot in subject.BINDINGS:
            changed=bytearray(self.data);changed[offsets[slot]+16]^=1
            with self.assertRaisesRegex(ValueError,'relocation'):subject.analyze(changed)
        for va in [0x6496558,0x6496570]:
            with self.assertRaisesRegex(ValueError,'Location'):subject.analyze(self.mutate(va))
        for owner in self.report['owners']:
            fde=int(owner['frames']['fde']['va'],16)
            with self.assertRaisesRegex(ValueError,'FDE'):subject.analyze(self.mutate(fde+12))

    def test_duplicate_relocation_record_is_not_shadowed(self):
        # Rewrite an earlier .rela.dyn record onto a checked
        # binding slot with a bogus addend: the genuine later
        # record shadowed it in the rels dict, so the slot still
        # certified as uniquely bound.
        sec=next(s for s in self.secs if s['name']=='.rela.dyn')
        records=[(struct.unpack_from('<Q',self.data,p)[0],p) for p in range(sec['offset'],sec['offset']+sec['size'],24)]
        slot=next(iter(subject.BINDINGS))
        slot_pos=next(p for a,p in records if a==slot)
        earlier=next(p for a,p in records if p<slot_pos and a not in subject.BINDINGS)
        changed=bytearray(self.data)
        struct.pack_into('<Q',changed,earlier,slot)
        struct.pack_into('<q',changed,earlier+16,-1)
        with self.assertRaisesRegex(ValueError,'duplicate relocation'):
            subject.analyze(changed)

    def test_public_identity_gate_rejects_modified_truncated_and_other_release(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'bad';out=Path(directory)/'out'
            p.write_bytes(self.mutate(0x4770f85))
            for path in [p,subject.ROOT/'artifacts/visor/captured/hl-visor']:
                with self.assertRaisesRegex(ValueError,'pinned node115'):subject.generate(path,out)
            p.write_bytes(self.data[:4096])
            with self.assertRaisesRegex(ValueError,'pinned node115'):subject.generate(p,out)
            self.assertFalse(out.exists())


class ExactShapeTests(unittest.TestCase):
    PARAMS={'capacity_shift':61,'closed_mask':1,'threshold':2,'delta':-2}

    def test_pinned_tables_read_only(self):
        with self.assertRaises(TypeError):subject.OWNERS['step']=(0,0,'')
        with self.assertRaises(TypeError):subject.BINDINGS[0x6496548]=0
        with self.assertRaises(TypeError):subject.DIRECT[0x4770fe7]=0

    def test_guard_exact_qword_and_shift(self):
        self.assertTrue(subject.guard_passes(self.PARAMS,(1<<61)-1))
        self.assertFalse(subject.guard_passes(self.PARAMS,1<<61))
        for bad in (True,1.0,(1<<64)):
            with self.assertRaisesRegex(ValueError,'exact|domain'):subject.guard_passes(self.PARAMS,bad)
        for bad in (True,61.0,64):
            with self.assertRaisesRegex(ValueError,'exact integer'):
                subject.guard_passes(dict(self.PARAMS,capacity_shift=bad),1)

    def test_attempt_exact_word_and_byte_parameters(self):
        self.assertEqual(subject.attempt_projection(self.PARAMS,4),('eligible',2))
        for bad in (True,4.0,-2):
            with self.assertRaisesRegex(ValueError,'domain'):subject.attempt_projection(self.PARAMS,bad)
        for name,bad in (('closed_mask',True),('threshold',2.0),('delta',128),('delta',-2.0)):
            with self.assertRaisesRegex(ValueError,'exact integer'):
                subject.attempt_projection(dict(self.PARAMS,**{name:bad}),4)

    def test_read_exact_buffer_address_and_length(self):
        data=bytes(range(256))*2
        original=subject.sections
        subject.sections=lambda image:[{'type':1,'address':0x1000,'size':0x100,'offset':0x10}]
        try:
            self.assertEqual(subject.read(data,0x1000,4),(0x10,data[0x10:0x14]))
            self.assertEqual(subject.read(bytearray(data),0x1000,0),(0x10,b''))
            # A negative length used to pass containment and return a
            # 412-byte slice; bool/float/list/str spellings aliased
            # the address, length or image (or crashed raw).
            for bad in [(data,0x1000,-100),(data,0x1000,True),
                        (data,0x1000,4.0),(data,True,4),
                        (data,4096.0,4),(data,-1,4),
                        (list(data),0x1000,4),('x'*512,0x1000,4)]:
                with self.assertRaisesRegex(ValueError,'exact'):
                    subject.read(*bad)
        finally:
            subject.sections=original


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the binary bytes stay untouched.
        import importlib
        import os
        subject = importlib.import_module('ip_permit_state_static')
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


class ReadPositiveLengthTests(unittest.TestCase):
    def test_zero_length_refused(self):
        # AST-extract read with a stubbed section table: a
        # zero length passed containment and attested a
        # truncated or empty extent. It must refuse; a positive
        # read still works.
        import ast as _ast
        src = (Path(__file__).resolve().parents[1] / "tools" / "ip_permit_state_static.py").read_text()
        nodes = [n for n in _ast.parse(src).body
                 if isinstance(n, _ast.FunctionDef) and n.name in ("read",)]
        ns = {"sections": lambda data: [
            {"type": 1, "flags": 2, "address": 0, "offset": 0,
              "size": 0x100, "name": ".text"}],
            "require": lambda c, m: (_ for _ in ()).throw(ValueError(m)) if not c else None,
            "U64": (1 << 64) - 1}
        exec(compile(_ast.Module(body=nodes, type_ignores=[]), "ip_permit_state_static.py", "exec"), ns)
        self.assertEqual(ns["read"](b"\x01\x02\x03\x04", 0, 2)[1], b"\x01\x02")
        for n in (0,):
            with self.assertRaises(ValueError):
                ns["read"](b"\x01\x02\x03\x04", 0, n)
