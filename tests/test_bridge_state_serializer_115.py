import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bridge_state_serializer_115 as ser  # noqa: E402
import fde_extents  # noqa: E402

PACKET = ROOT / 'research/work-items/bridge-state-serializer-115'
DATA = ser.TARGET.read_bytes()
IMAGE = ser.B.Image(DATA)
_, RECS, _ = fde_extents.fde_extents(DATA)
BY_START = {r['start']: r for r in RECS}
BODIES = ser.load_bodies(IMAGE, BY_START)
INLINE = ser.inline_map(BODIES)
ROOT_COPY, SECOND, THIRD = ser.COPIES
PTR = 0x4000_0000


def make(ring, flag_seed=3):
    rng = ser.random.Random(flag_seed)
    st = ser.make_state(rng, 'unit')
    ser.set_ring(st, *ring)
    return st, bytes(rng.getrandbits(8) for _ in range(ser.SER_SIZE))


def both(copy, flag, ring, k=-1, sh=None):
    st, sb = make(ring)
    eng = ser.engine_case(IMAGE, BODIES, copy, flag, st, sb, k, sh)
    return eng, ser.model_case(flag, st, k, sh, INLINE[copy]), st


class RingDescriptor(unittest.TestCase):
    def test_wrapped_ring_two_slices(self):
        w = ser.ring_words(6, PTR, 8, 5)
        self.assertEqual(w, [2, PTR + 2 * 0x68, PTR + 6 * 0x68, PTR, PTR + 0x68, 0, PTR + 6 * 0x68, PTR, 1])

    def test_contiguous_ring_has_empty_second_slice(self):
        w = ser.ring_words(2, PTR, 8, 5)
        # first slice runs to the end of the buffer (6 slots), the whole length fits in it
        self.assertEqual(w[8], 0)
        self.assertEqual(w[1], PTR + 6 * 0x68)
        self.assertEqual(w[2], PTR + 11 * 0x68)

    def test_empty_ring_is_all_base(self):
        self.assertEqual(ser.ring_words(3, PTR, 8, 0), [2, PTR, PTR, PTR, PTR, 0, PTR, PTR, 0])

    def test_niche_forms(self):
        self.assertEqual(ser.ring_words(ser.ERR_NICHE, 0, 5, 9), [0, 0, 0, 5, 0, 0, 0, 5, 0])
        self.assertEqual(ser.ring_words(ser.ERR_NICHE, 7, 5, 9), [1, 0, 7, 5, 1, 0, 7, 5, 9])

    def test_head_above_capacity_takes_whole_capacity(self):
        w = ser.ring_words(12, PTR, 8, 3)
        self.assertEqual(w[1], PTR + 8 * 0x68)

    def test_matches_machine_code(self):
        for ring in [(r[1], r[2], r[3], r[4]) for r in ser.RING_FIXED]:
            for copy in ser.COPIES:
                (ev, out, _), (mev, mout), _ = both(copy, 2, ring)
                self.assertEqual(ev, mev, ring)
                self.assertEqual(out, mout)


class CleanRun(unittest.TestCase):
    def test_named_flag_writes_five_keys_in_order(self):
        (ev, out, steps), _, st = both(ROOT_COPY, 1, (5, PTR, 8, 3))
        self.assertEqual([e[2] for e in ev if e[0] == 'key'], list(ser.KEYS))
        self.assertEqual(out, (ser.OK_MARK, ser.CANARY[1], ser.CANARY[2]))
        self.assertEqual(len(ev), 21)
        self.assertGreater(steps, 100)

    def test_unnamed_flags_write_no_keys(self):
        for flag in (0, 2, 0xff):
            (ev, out, _), model, _ = both(ROOT_COPY, flag, (5, PTR, 8, 3))
            self.assertFalse([e for e in ev if e[0] == 'key'])
            self.assertEqual(len(ev), 16)
            self.assertEqual((ev, out), model)

    def test_header_arm_follows_flag_zero(self):
        (ev0, _, _), _, _ = both(ROOT_COPY, 0, (5, PTR, 8, 3))
        (ev1, _, _), _, _ = both(ROOT_COPY, 1, (5, PTR, 8, 3))
        self.assertEqual(ev0[0][0], 'begin0')
        self.assertEqual(ev1[0][0], 'begin1')
        self.assertEqual(ev0[0][3], 0xf)

    def test_scalar_members_read_state_words(self):
        (ev, _, _), _, st = both(ROOT_COPY, 0, (5, PTR, 8, 3))
        by = {e[0]: e for e in ev}
        self.assertEqual(by['f64'][-1], st[0x1c0])
        self.assertEqual(by['bal'][-1], st[0x1c8])
        self.assertEqual(by['pruned'][-1], st[0x1d0])
        self.assertEqual(by['oaw'][-1], st[0x1e4])
        self.assertLess(st[0x1e4], 1 << 32)

    def test_copy_variants_detected_from_bytes(self):
        self.assertEqual(INLINE, {ROOT_COPY: (False, False), SECOND: (True, True), THIRD: (True, False)})

    def test_second_copy_f64_uses_result_buffer(self):
        (ev, _, _), _, st = both(SECOND, 0, (5, PTR, 8, 3))
        f64 = [e for e in ev if e[0] == 'f64'][0]
        self.assertEqual(f64[1], ser.FRAME)
        self.assertEqual(f64[3], st[0x1c0])

    def test_pruned_name_inline_in_second_and_third_copy(self):
        for copy in (SECOND, THIRD):
            (ev, _, _), _, _ = both(copy, 1, (5, PTR, 8, 3))
            pruned = [e for e in ev if e[0] == 'pruned'][0]
            self.assertEqual(len(pruned), 4)
        (ev, _, _), _, _ = both(ROOT_COPY, 1, (5, PTR, 8, 3))
        pruned = [e for e in ev if e[0] == 'pruned'][0]
        self.assertEqual(pruned[3], b'last_pruned_deposit_block_number')


class ErrorExits(unittest.TestCase):
    def test_header_error_is_wrapped(self):
        (ev, out, _), (mev, mout), _ = both(ROOT_COPY, 1, (5, PTR, 8, 3), 0, 2)
        self.assertEqual(out, (ser.ERR_NICHE, 3, 0x5555))
        self.assertEqual((ev, out), (mev, mout))

    def test_key_error_is_wrapped_with_rax_rdx(self):
        sh = 3
        (ev, out, _), _, _ = both(ROOT_COPY, 1, (5, PTR, 8, 3), 1, sh)
        self.assertEqual(ev[-1][0], 'key')
        self.assertEqual(out, (ser.ERR_NICHE, ser.MASK, 0x7777))

    def test_member_error_is_copied(self):
        (ev, out, _), _, _ = both(ROOT_COPY, 1, (5, PTR, 8, 3), 2, 0)
        self.assertEqual(ev[-1][0], 'eth')
        self.assertEqual(out, ser.FAIL_SHAPES[0])

    def test_near_ok_marker_is_still_an_error(self):
        near = ser.FAIL_SHAPES.index((ser.OK_MARK + 1, 0xdddd, 0xeeee))
        (ev, out, _), model, _ = both(ROOT_COPY, 0, (5, PTR, 8, 3), 3, near)
        self.assertEqual(out[0], ser.OK_MARK + 1)
        self.assertEqual((ev, out), model)

    def test_nothing_runs_after_failure(self):
        for k in range(0, 21):
            roles = ser.role_list(1, INLINE[ROOT_COPY])
            poss = ser.possible_shapes(roles[k], INLINE[ROOT_COPY])
            (ev, out, _), model, _ = both(ROOT_COPY, 1, (5, PTR, 8, 3), k, poss[0])
            self.assertEqual(len(ev), k + 1)
            self.assertEqual((ev, out), model)


class Sweep(unittest.TestCase):
    def test_every_97th_case_matches_the_machine_code(self):
        n = 0
        for idx, copy, flag, ring, k, sh, st, sb in ser.case_stream(INLINE, every=97):
            eng = ser.engine_case(IMAGE, BODIES, copy, flag, st, sb, k, sh)[:2]
            self.assertEqual(eng, ser.model_case(flag, st, k, sh, INLINE[copy]), (idx, copy, flag, ring[0], k))
            n += 1
        self.assertGreater(n, 150)

    def test_stream_is_deterministic_and_large(self):
        a = [c[0] for c in ser.case_stream(INLINE, every=211)]
        b = [c[0] for c in ser.case_stream(INLINE, every=211)]
        self.assertEqual(a, b)
        self.assertGreater(len(list(ser.case_stream(INLINE, every=1))), 10000)


class NegativeControls(unittest.TestCase):
    def _subset(self):
        out = []
        for idx, copy, flag, ring, k, sh, st, sb in ser.case_stream(INLINE, every=53):
            ev, o, _ = ser.engine_case(IMAGE, BODIES, copy, flag, st, sb, k, sh)
            out.append(((flag, st, k, sh, INLINE[copy]), (ev, o)))
        return out

    def test_wrong_reconstructions_are_caught(self):
        subset = self._subset()
        for name, knobs in ser.MUTANTS:
            bad = 0
            with ser.Knobs(**knobs):
                for (flag, st, k, sh, inl), (ev, o) in subset:
                    if ser.model_case(flag, st, k, sh, inl) != (ev, o):
                        bad += 1
            self.assertGreater(bad, 0, name)

    def test_defaults_restored_after_knobs(self):
        with ser.Knobs(elem=1):
            self.assertEqual(ser.KNOBS['elem'], 1)
        self.assertEqual(ser.KNOBS['elem'], 0x68)

    def test_corrupted_displacement_is_caught(self):
        rows = BODIES[ROOT_COPY][1]
        sites = ser.find_patch_sites(rows, ROOT_COPY)
        self.assertEqual(len(sites), 10)
        for name, (va, val) in sorted(sites.items()):
            pimg = ser.PatchedImage(DATA, {va: val})
            bad = 0
            for idx, copy, flag, ring, k, sh, st, sb in ser.case_stream(INLINE, every=211):
                if copy != ROOT_COPY:
                    continue
                try:
                    ev, o, _ = ser.engine_case(pimg, BODIES, copy, flag, st, sb, k, sh)
                except ser.Reject:
                    bad += 1
                    continue
                if ser.model_case(flag, st, k, sh, INLINE[copy]) != (ev, o):
                    bad += 1
            self.assertGreater(bad, 0, name)

    def test_wrong_digest_rejected(self):
        with self.assertRaises(ser.Reject):
            ser.check_sha(bytes([DATA[0] ^ 1]) + DATA[1:])

    def test_non_fde_start_rejected(self):
        with self.assertRaises(ser.Reject):
            ser.load_bodies(IMAGE, BY_START, (ROOT_COPY + 1,))

    def test_truncated_body_rejected(self):
        short = dict(BY_START)
        short[ROOT_COPY] = dict(BY_START[ROOT_COPY], end=ROOT_COPY + 0x200)
        with self.assertRaises(ser.Reject):
            ser.load_bodies(IMAGE, short, (ROOT_COPY,))

    def test_missing_callee_stub_rejected(self):
        st, sb = make((5, PTR, 8, 3))
        roles = dict(BODIES[ROOT_COPY][2])
        roles.pop(next(iter(roles)))
        with self.assertRaises(ser.Reject):
            ser.execute(IMAGE, ROOT_COPY, roles, 1, st, sb, -1, (0, 0, 0))

    def test_step_limit_rejected(self):
        st, sb = make((5, PTR, 8, 3))
        with self.assertRaises(ser.Reject):
            ser.execute(IMAGE, ROOT_COPY, BODIES[ROOT_COPY][2], 1, st, sb, -1, (0, 0, 0), limit=40)

    def test_unsupported_instruction_rejected(self):
        with self.assertRaises(ser.Reject):
            ser.decode(IMAGE, 0x5fe820)


class Evidence(unittest.TestCase):
    def test_generated_files_match_the_tool(self):
        result = ser.build(DATA)
        files = ser.render(result)
        for name, text in files.items():
            self.assertEqual((PACKET / name).read_text(encoding='ascii'), text, name)
        summary = json.loads(files['summary.json'])
        self.assertEqual(summary['cases'], summary['matches'])
        self.assertGreaterEqual(summary['cases'], 10000)
        self.assertGreaterEqual(summary['negative_controls'], 30)
        self.assertEqual(summary['negative_controls'], summary['negative_detected'])
        self.assertEqual(json.loads(files['measure.json'])['cases'], summary['cases'])

    def test_manifest_hashes(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        names = set()
        for line in lines:
            digest, name = line.split('  ')
            names.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn('MANIFEST.sha256', names)
        self.assertEqual(names, {p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256'})


# ---- exact-record tests (appended) ----
def _exact_image(ser, chunks):
    """Manual capture image over (base, bytes) chunks; no ELF fixture needed."""
    data = b''
    secs = []
    for base, blob in chunks:
        secs.append({'type': 1, 'name': '.text', 'address': base, 'size': len(blob), 'offset': len(data)})
        data += blob
    img = ser.B.Image.__new__(ser.B.Image)
    img.data = data
    img.secs = secs
    img.rela = {'type': 4, 'name': '.rela.dyn', 'address': 0x8000, 'size': 24, 'offset': 0}
    img.cache = {}
    return img


def _prog_image(ser, prog, base=0x1000):
    return _exact_image(ser, [(base, bytes(prog) + b'\x00' * max(0, 0x100 - len(prog)))])


def _build_body(ser, base):
    """A 22-call body with the serializer call shape, for fixture-free harness tests."""
    FRAME, SER, STATE = ser.FRAME, ser.SER_ADDR, ser.STATE_ADDR
    out = bytearray()
    call_fix = []
    lea_fix = []

    def emit(bs):
        out.extend(bs)

    def mov32(reg, val):
        if reg >= 8:
            emit(bytes([0x41, 0xb8 + reg - 8]) + val.to_bytes(4, 'little'))
        else:
            emit(bytes([0xb8 + reg]) + val.to_bytes(4, 'little'))

    def load32(reg, disp):
        rex = 0x41 | (4 if reg >= 8 else 0)
        emit(bytes([rex, 0x8b, 0x80 | ((reg & 7) << 3) | 6]) + disp.to_bytes(4, 'little'))

    def lea32(reg, disp):
        rex = 0x41 | (4 if reg >= 8 else 0)
        emit(bytes([rex, 0x8d, 0x80 | ((reg & 7) << 3) | 6]) + disp.to_bytes(4, 'little'))

    def lea_rip(reg, label):
        emit(bytes([0x48, 0x8d, 0x05 | (reg << 3)]))
        lea_fix.append((len(out), label))
        emit(b'\x00\x00\x00\x00')

    def call(target):
        emit(b'\xe8')
        call_fix.append((len(out), target))
        emit(b'\x00\x00\x00\x00')

    def setup5(a0, a1, a2, a3, a4):
        mov32(7, a0); mov32(6, a1); mov32(2, a2); mov32(1, a3); mov32(8, a4)

    emit(b'\x49\xbe' + STATE.to_bytes(8, 'little'))  # mov r14, STATE
    targets = [0x3000 + 0x10 * i for i in range(22)]
    names = ['begin1', 'begin0', 'key', 'eth', 'key', 'ring', 'key', 'f60', 'key', 'f64', 'key', 'f180',
             'f1d8', 'f80', 'fb8', 'f1a0', 'ff0', 'f128', 'bal', 'pruned', 'oaw', 'tail']
    key_i = 0
    for i, name in enumerate(names):
        if name in ('begin0', 'begin1'):
            setup5(FRAME, SER, 15, 0, 0)
        elif name == 'key':
            lea_rip(6, 'key%d' % key_i)
            mov32(7, SER); mov32(2, len(ser.KEYS[key_i])); mov32(1, 0); mov32(8, 0)
            key_i += 1
        elif name == 'eth':
            mov32(7, FRAME); lea32(6, 0x18); mov32(2, SER); mov32(1, 0); mov32(8, 0)
        elif name == 'ring':
            mov32(0, 1); emit(b'\x6b\xc0\x68'); emit(b'\x05' + (FRAME - 0x20).to_bytes(4, 'little'))
            emit(b'\x89\xc7'); mov32(6, SER); lea32(2, 0x160); mov32(1, 0); mov32(8, 0)
        elif name == 'f60':
            mov32(7, FRAME); mov32(6, SER); lea32(2, 0x60); mov32(1, 0); mov32(8, 0)
        elif name == 'f64':
            emit(b'\xf2\x41\x0f\x10\x86' + (0x1c0).to_bytes(4, 'little'))
            setup5(FRAME, SER, 0, 0, 0)
        elif name == 'f180':
            mov32(7, FRAME); lea32(6, 0x180); mov32(2, SER); mov32(1, 0); mov32(8, 0)
        elif name in ('f1d8', 'f80', 'fb8', 'f1a0', 'ff0'):
            disp = {'f1d8': 0x1d8, 'f80': 0x80, 'fb8': 0xb8, 'f1a0': 0x1a0, 'ff0': 0xf0}[name]
            mov32(7, FRAME); mov32(6, SER); lea32(2, disp); mov32(1, 0); mov32(8, 0)
        elif name == 'f128':
            mov32(7, FRAME); mov32(6, SER); lea32(2, 0x178); emit(b'\x83\xc2\xb0'); mov32(1, 0); mov32(8, 0)
        elif name == 'bal':
            mov32(7, FRAME); mov32(6, SER); lea_rip(2, 'bal'); load32(8, 0x1c8)
            mov32(1, 0); emit(b'\x80\x7e\x0b\x01'); emit(b'\x0f\x95\xc1')
        elif name == 'pruned':
            mov32(7, FRAME); mov32(6, SER); load32(2, 0x1d0); mov32(1, 0); mov32(8, 0)
        elif name == 'oaw':
            mov32(7, FRAME); mov32(6, SER); lea_rip(2, 'oaw'); mov32(1, 3); load32(8, 0x1e4)
        else:  # tail
            setup5(FRAME, SER, STATE, 0, 0)
        call(targets[i])
    emit(b'\xc3')
    body_len = len(out)
    labels = {}
    for j, key in enumerate(ser.KEYS):
        labels['key%d' % j] = len(out)
        out.extend(key)
    labels['bal'] = len(out); out.extend(b'bal')
    labels['oaw'] = len(out); out.extend(b'oaw')
    out.extend(b'\x00' * 0x100)
    for pos, target in call_fix:
        rel = target - (base + pos + 4)
        out[pos:pos + 4] = (rel & 0xffffffff).to_bytes(4, 'little')
    for pos, label in lea_fix:
        rel = (base + labels[label]) - (base + pos + 4)
        out[pos:pos + 4] = (rel & 0xffffffff).to_bytes(4, 'little')
    return bytes(out), body_len, targets


def _crafted(ser):
    chunks = []
    recs = {}
    for base in ser.COPIES:
        blob, body_len, _ = _build_body(ser, base)
        chunks.append((base, blob))
        recs[base] = {'start': base, 'end': base + body_len, 'lsda': None}
    image = _exact_image(ser, chunks)
    bodies = ser.load_bodies(image, recs, ser.COPIES)
    return image, recs, bodies


class ExactRecordTests(unittest.TestCase):
    PTR = 0x4000_0000

    def exact_st(self, ring=(5, 0x4000_0000, 8, 3), seed=3):
        rng = ser.random.Random(seed)
        st = ser.make_state(rng, 'unit')
        ser.set_ring(st, *ring)
        return st

    def test_ring_and_model_records(self):
        self.assertEqual(ser.ring_words(6, self.PTR, 8, 5),
                         [2, self.PTR + 2 * 0x68, self.PTR + 6 * 0x68, self.PTR, self.PTR + 0x68, 0,
                          self.PTR + 6 * 0x68, self.PTR, 1])
        self.assertEqual(ser.ring_words(ser.ERR_NICHE, 7, 5, 9), [1, 0, 7, 5, 1, 0, 7, 5, 9])
        for words in ((True, self.PTR, 8, 5), (6, 1.0, 8, 5), (6, self.PTR, '8', 5), (6, self.PTR, 8, -1),
                      (ser.MASK + 1, self.PTR, 8, 5), (ser.ERR_NICHE, True, 5, 9), (6, self.PTR, 8, None)):
            with self.assertRaises(ser.Reject):
                ser.ring_words(*words)
        st = self.exact_st()
        ev = ser.model_events(1, st)
        self.assertEqual(len(ev), 21)
        self.assertEqual([e[2] for e in ev if e[0] == 'key'], list(ser.KEYS))
        self.assertEqual(len(ser.model_events(0, st)), 16)
        self.assertEqual(ser.model_run(1, st, -1, (0, 0, 0))[1], (ser.OK_MARK, ser.CANARY[1], ser.CANARY[2]))
        self.assertEqual(ser.model_run(1, st, 2, ser.FAIL_SHAPES[0])[1], ser.FAIL_SHAPES[0])
        self.assertTrue(ser.fail_possible('eth', ser.FAIL_SHAPES[0]))
        self.assertFalse(ser.fail_possible('eth', (ser.OK_MARK, 0, 0)))
        bad_st = dict(st); bad_st[0x1c8] = True
        big_st = dict(st); big_st[0x1e4] = 1 << 40
        inco_st = dict(st); inco_st[0x160] = 99
        float_st = {float(k): v for k, v in st.items() if type(k) is int}
        for flag, bad, var in ((True, st, (False, False)), (1.0, st, (False, False)), (256, st, (False, False)),
                               ('x', st, (False, False)), (1, bad_st, (False, False)), (1, big_st, (False, False)),
                               (1, inco_st, (False, False)), (1, float_st, (False, False)), (1, [0] * 8, (False, False)),
                               (1, st, [True, False]), (1, st, 'ab'), (1, st, (1, 0)), (1, st, (True,)), (1, st, None)):
            with self.assertRaises(ser.Reject):
                ser.model_events(flag, bad, var)
        for fail_k, shape in ((True, (0, 0, 0)), (1.5, (0, 0, 0)), (99, (0, 0, 0)), (-2, (0, 0, 0)),
                              (2, [0, 1, 2]), (2, 'abc'), (2, (True, 1, 2)), (0, (3, 4)), (2, (0, 1, ser.MASK + 1))):
            with self.assertRaises(ser.Reject):
                ser.model_run(1, st, fail_k, shape)
        for role, shape, var in (('bogus', (0, 0, 0), (False, False)), ('eth', [0, 0, 0], (False, False)),
                                 ('f64', (2, 0, 0), [False, False])):
            with self.assertRaises(ser.Reject):
                ser.fail_possible(role, shape, var)
        with self.assertRaises(ser.Reject):
            with ser.Knobs(bogus=1):
                pass
        for kw in (dict(elem=True), dict(elem=1.5), dict(count='x'), dict(wrap='key'), dict(arm=1),
                   dict(swap_at=99), dict(oaw_mask=1 << 40), dict(bal_src=0x999)):
            with self.assertRaises(ser.Reject):
                with ser.Knobs(**kw):
                    ser.model_events(1, st)
        disp = ser._DISP_STR['tail']
        self.assertEqual(ser._events_snapshot([('tail', ser.FRAME, 'ser', disp)]), [('tail', ser.FRAME, 'ser', disp)])
        self.assertEqual(ser._events_snapshot([('tail', ser.FRAME, disp, 'ser')]), [('tail', ser.FRAME, disp, 'ser')])
        for bad_event in (('tail', ser.FRAME, 1, 'ser'), ('tail', ser.FRAME, ['ser'], disp),
                          ('tail', ser.FRAME, 'ser', 'ser'), ('tail', ser.FRAME, 'ser', 1.5)):
            with self.assertRaises(ser.Reject):
                ser._events_snapshot([bad_event])

    def test_machine_records(self):
        prog = bytes([0xb8, 5, 0, 0, 0, 0x83, 0xc0, 3, 0x6b, 0xc0, 4, 0xf6, 0xc0, 0x20, 0x0f, 0x95, 0xc1,
                      0x0f, 0x43, 0xd0, 0xf2, 0x0f, 0x10, 0xc1, 0xf2, 0x0f, 0x11, 0xc1, 0x0f, 0x28, 0xc0,
                      0x0f, 0x29, 0xc1, 0x50, 0x58, 0xe8, 0xd7, 0x0f, 0x00, 0x00, 0xc3])
        img = _prog_image(ser, prog)
        m = ser.Machine(img, {0x2000: lambda mm, args: 7})
        m.run(0x1000)
        self.assertEqual(m.regs[0], 7)
        m2 = ser.Machine(img, {})
        m2.store(0x1000_0000, 0xff, 1)
        self.assertEqual(m2.load(0x1000_0000, 1), 0xff)
        m2.store(0x1000_0000, (1 << 128) - 1, 16)
        self.assertEqual(m2.load(0x1000_0000, 16), (1 << 128) - 1)
        m2.put(('reg', 1), 0x1234, 8)
        self.assertEqual(m2.get(('reg', 1), 8), 0x1234)
        self.assertEqual(m2.get(('reg', 1), 1), 0x34)
        m2.setflags(0, 8, cf=True)
        self.assertEqual((m2.zf, m2.cf), (True, True))
        before = dict(m2.mem)
        for addr, value, n in ((0x1000_0000, -1, 1), (0x1000_0000, 256, 1), (0x1000_0000, True, 1),
                               (0x1000_0000, 1.5, 1), (0x1000_0000, 5, 3), (0x1000_0000, 5, 0), (1.5, 5, 1)):
            with self.assertRaises(ser.Reject):
                m2.store(addr, value, n)
        self.assertEqual(m2.mem, before)
        for rm, value, size in ((('reg', True), 7, 8), (('reg', 1.0), 7, 8), (('reg', 1), -1, 8),
                                (('reg', 1), 1.5, 8), (('reg', 1), 5, 3), (['reg', 1], 7, 8), (('bogus', 1), 7, 8)):
            with self.assertRaises(ser.Reject):
                m2.put(rm, value, size)
        self.assertEqual(m2.regs[1], 0x1234)
        with self.assertRaises(ser.Reject):
            m2.get(('reg', True), 8)
        with self.assertRaises(ser.Reject):
            m2.get(('reg', 1), 3)
        with self.assertRaises(ser.Reject):
            m2.load(0x1000_0000, 3)
        with self.assertRaises(ser.Reject):
            m2.load(0x1000_0000, True)
        for rm in (('reg', 1), ('mem', 1, None, 1, 1.5, False), ('mem', True, None, 1, 0, False),
                   ('mem', 1, 2, 3, 0, False), ('mem', 1), ('bogus', 1)):
            with self.assertRaises(ser.Reject):
                m2.ea(rm)
        with self.assertRaises(ser.Reject):
            m2.setflags(0, 3)
        with self.assertRaises(ser.Reject):
            m2.setflags(0, 8, cf=5)
        with self.assertRaises(ser.Reject):
            m2.setflags(1.5, 8)
        with self.assertRaises(ser.Reject):
            m2.xget(('bogus', 1))
        for entry, limit in ((True, 2000), (4096.0, 2000), ('x', 2000), (0x1000, True), (0x1000, 1.5), (0x1000, 0)):
            with self.assertRaises(ser.Reject):
                ser.Machine(img, {}).run(entry, limit=limit)
        with self.assertRaises(ser.Reject):
            ser.Machine(object(), {})
        with self.assertRaises(ser.Reject):
            ser.Machine(img, [])
        with self.assertRaises(ser.Reject):
            ser.Machine(img, {0x2000: 42})
        for bad in (1.5, [7, 8], (7,), (7, 8, 9), True, -1, 'x', None):
            with self.assertRaises(ser.Reject):
                ser.Machine(img, {0x2000: lambda mm, a, bad=bad: bad}).run(0x1000)
        for va in (True, 4096.0, 'x', None):
            with self.assertRaises(ser.Reject):
                ser.decode(img, va)
        self.assertEqual(ser.decode(img, 0x1000).op, 'movimm')
        self.assertEqual(ser.text_at(m2, 0x1000_0000, 1), b'\xff')

    def test_harness_records(self):
        self.assertEqual(ser.norm(ser.SER_ADDR), 'ser')
        self.assertEqual(ser.norm(ser.STATE_ADDR + 0x18), 's+0x18')
        self.assertEqual(ser.norm(42), 42)
        for bad in (float(ser.SER_ADDR), 'x', True, -1, None):
            with self.assertRaises(ser.Reject):
                ser.norm(bad)
        self.assertEqual(ser.Run(-1, (0, 0, 0)).fail_k, -1)
        for fail_k, shape in ((True, (0, 0, 0)), (0, [0, 0, 0]), (99, (0, 0, 0)), (0, 'abc')):
            with self.assertRaises(ser.Reject):
                ser.Run(fail_k, shape)
        st = self.exact_st()
        self.assertEqual(st[0x160], 5)
        with self.assertRaises(ser.Reject):
            ser.make_state(ser.random.Random(1), 42)

        class BogusRng:
            def getrandbits(self, n):
                return True

            def choice(self, seq):
                return seq[0]

        with self.assertRaises(ser.Reject):
            ser.make_state(BogusRng(), 'x')
        with self.assertRaises(ser.Reject):
            ser.make_state(object(), 'x')
        for words in ((True, self.PTR, 8, 3), ('x', self.PTR, 8, 3), (5, self.PTR, 8, -1)):
            with self.assertRaises(ser.Reject):
                ser.set_ring(self.exact_st(), *words)
        self.assertEqual(len(ser.ring_cases(ser.random.Random(1), 40)), 40)
        for count in (5, True, 1.5, 'x'):
            with self.assertRaises(ser.Reject):
                ser.ring_cases(ser.random.Random(1), count)
        img = _prog_image(ser, b'\xc3')
        rows = [ser.Insn(va=0x1000 + 5 * i, length=5, raw=b'\xe8\x00\x00\x00\x00', op='call', w=False,
                         size=8, reg=None, rm=None, imm=None, target=0x3000 + 0x10 * i, ext=None) for i in range(22)]
        self.assertEqual(ser.sequence_of(img, rows)[:2], [0x3000, 0x3010])
        with self.assertRaises(ser.Reject):
            ser.sequence_of(object(), rows)
        with self.assertRaises(ser.Reject):
            ser.sequence_of(img, 'x')
        roles = ser.assign_roles([0x3000 + 0x10 * i for i in range(22)])
        self.assertEqual(roles[0x3000], ('begin1', 'begin'))
        for seq, var in (('x' * 22, (False, False)), ([True] + [0x3000 + 0x10 * i for i in range(21)], (False, False)),
                         ([0x3000 + 0x10 * i for i in range(22)], [True, False]),
                         ((0x3000 + 0x10 * i for i in range(22)), (False, False))):
            with self.assertRaises(ser.Reject):
                ser.assign_roles(seq if type(seq) is not tuple else list(seq)[:0] or seq, var) if False else ser.assign_roles(seq, var)
        stubs = ser.make_stubs(roles, ser.Run(-1, (0, 0, 0)))
        self.assertEqual(len(stubs), 22)
        for bad_roles, run in (({0x3000: ('eth', 'bogus')}, ser.Run(-1, (0, 0, 0))), ([('eth', 'plain')], ser.Run(-1, (0, 0, 0))),
                               ({0x3000: ('eth', 'plain')}, object()), ({True: ('eth', 'plain')}, ser.Run(-1, (0, 0, 0))),
                               ({0x3000: ('key', 'plain')}, ser.Run(-1, (0, 0, 0)))):
            with self.assertRaises(ser.Reject):
                ser.make_stubs(bad_roles, run)
        self.assertEqual(ser.possible_shapes('eth', (False, False)), [0, 1, 2, 3, 5, 6, 7])
        with self.assertRaises(ser.Reject):
            ser.possible_shapes('bogus', (False, False))
        self.assertEqual(ser.role_list(1)[:2], ['begin1', 'key'])
        with self.assertRaises(ser.Reject):
            ser.role_list(True)
        self.assertEqual(ser.hexs((0xabc, 5)), 'abc,5')
        for bad in ((True, 5), (1.5,), 'ab', 42):
            with self.assertRaises(ser.Reject):
                ser.hexs(bad)
        with self.assertRaises(ser.Reject):
            ser.inline_map({ser.COPIES[0]: (None, None, None, [True, False])})
        with self.assertRaises(ser.Reject):
            ser.text_at(ser.Machine(img, {}), 0x1000_0000, True)

    def test_bodies_and_cases(self):
        image, recs, bodies = _crafted(ser)
        self.assertEqual(ser.inline_map(bodies), {c: (True, True) for c in ser.COPIES})
        st = self.exact_st()
        serb = bytes(ser.SER_SIZE)
        ev, out, steps = ser.engine_case(image, bodies, ser.COPIES[0], 1, st, serb, -1, None)
        self.assertEqual(len(ev), 22)
        self.assertEqual(out, ser.CANARY)
        self.assertGreater(steps, 40)
        ev2, out2, _ = ser.engine_case(image, bodies, ser.COPIES[0], 1, st, serb, 3, 0)
        self.assertEqual(len(ev2), 22)
        self.assertEqual([e[0] for e in ev2[:4]], ['begin1', 'begin0', 'key', 'eth'])
        mev, mout = ser.model_case(1, st, -1, None, (True, True))
        self.assertEqual(len(mev), 21)
        self.assertEqual(mout, (ser.OK_MARK, ser.CANARY[1], ser.CANARY[2]))
        self.assertEqual(ser.model_case(1, st, 2, 0, (True, True))[1], ser.FAIL_SHAPES[0])
        sites = ser.find_patch_sites(bodies[ser.COPIES[0]][1], ser.COPIES[0])
        self.assertEqual(len(sites), 10)
        patched = ser.PatchedImage.__new__(ser.PatchedImage)
        patched.data = image.data; patched.secs = image.secs; patched.rela = image.rela; patched.cache = {}
        patched.patches = {ser.COPIES[0]: 0x90}
        self.assertEqual(patched.read(ser.COPIES[0], 1), b'\x90')
        for patches in ({ser.COPIES[0]: 256}, {ser.COPIES[0]: True}, {1.5: 0x90}, [(ser.COPIES[0], 0x90)]):
            patched.patches = patches
            with self.assertRaises(ser.Reject):
                patched.read(ser.COPIES[0], 1)
        patched.patches = {}
        with self.assertRaises(ser.Reject):
            patched.read(1.5, 2)
        stream = list(ser.case_stream({c: (True, True) for c in ser.COPIES}, every=997))
        self.assertGreater(len(stream), 10)
        self.assertEqual(stream[0][2], 0)
        for every, offset, inl in ((1.5, 0, {c: (True, True) for c in ser.COPIES}), (0, 0, {c: (True, True) for c in ser.COPIES}),
                                   (2, 99, {c: (True, True) for c in ser.COPIES}), (1, 0, {}),
                                   (1, 0, {c: [True, True] for c in ser.COPIES})):
            with self.assertRaises(ser.Reject):
                next(ser.case_stream(inl, every=every, offset=offset))
        roles1 = bodies[ser.COPIES[0]][2]
        for entry, flag, ser_b, fail_k, shape, roles in (
                (ser.COPIES[0], 256, serb, -1, (0, 0, 0), roles1), (ser.COPIES[0], True, serb, -1, (0, 0, 0), roles1),
                (ser.COPIES[0], 0, bytearray(serb), -1, (0, 0, 0), roles1), (ser.COPIES[0], 0, b'\x00' * 10, -1, (0, 0, 0), roles1),
                (ser.COPIES[0] + 0x40, 0, serb, -1, (0, 0, 0), roles1), (ser.COPIES[0], 0, serb, 99, (0, 0, 0), roles1),
                (ser.COPIES[0], 0, serb, 0, [0, 0, 0], roles1), (ser.COPIES[0], 0, serb, -1, (0, 0, 0), {0x3000: ('eth', 'bogus')})):
            with self.assertRaises(ser.Reject):
                ser.execute(image, entry, roles, flag, st, ser_b, fail_k, shape)
        with self.assertRaises(ser.Reject):
            ser.execute(image, ser.COPIES[0], roles1, 0, dict(st, raw=[True] * 64), serb, -1, (0, 0, 0))
        for k, sh in ((0, True), (0, -1), (5, None), (0, 1.5), (True, 0)):
            with self.assertRaises(ser.Reject):
                ser.model_case(1, st, k, sh, (True, True))
            with self.assertRaises(ser.Reject):
                ser.engine_case(image, bodies, ser.COPIES[0], 1, st, serb, k, sh)
        with self.assertRaises(ser.Reject):
            ser.load_bodies(image, recs, [ser.COPIES[0]])
        with self.assertRaises(ser.Reject):
            ser.load_bodies(image, {ser.COPIES[0]: {'start': ser.COPIES[0], 'end': 'x'}}, (ser.COPIES[0],))
        with self.assertRaises(ser.Reject):
            ser.load_bodies(object(), recs, (ser.COPIES[0],))
        with self.assertRaises(ser.Reject):
            ser.find_patch_sites(bodies[ser.COPIES[0]][1][:3], ser.COPIES[0])
        with self.assertRaises(ser.Reject):
            ser.find_patch_sites(bodies[ser.COPIES[0]][1], 'x')

    def test_controls_and_output_records(self):
        sts = []
        for ring in ser.RING_FIXED:
            sts.append(self.exact_st((ring[1], ring[2], ring[3], ring[4])))
        cases = []
        for flag in (0, 1, 2, 0xff):
            for st in sts:
                for var in ((False, False), (True, True), (True, False)):
                    full_len = len(ser.model_events(flag, st, var))
                    cases.append((flag, st, -1, None, var))
                    for k in (0, 1, 3, 4, 8):
                        if k < full_len:
                            cases.append((flag, st, k, 0, var))
        base = [ser.model_case(*c) for c in cases]
        for name, knobs in ser.MUTANTS:
            bad = 0
            with ser.Knobs(**knobs):
                for c, want in zip(cases, base):
                    if ser.model_case(*c) != want:
                        bad += 1
            self.assertGreater(bad, 0, name)
        with ser.Knobs(elem=1):
            self.assertEqual(ser.KNOBS['elem'], 1)
        self.assertEqual(ser.KNOBS['elem'], 0x68)
        image, recs, bodies = _crafted(ser)
        st = self.exact_st()
        with self.assertRaises(ser.Reject):
            ser.run_controls(b'crafted', image, bodies, recs,
                             [((True, st, -1, None, (True, True)), ([], (0, 0, 0)))])
        with self.assertRaises(ser.Reject):
            ser.run_controls(b'crafted', image, bodies, recs,
                             [((1, st, -1, None, (True, True)), ([('bogus', 1)], (0, 0, 0)))])
        with self.assertRaises(ser.Reject):
            ser.check_sha('abc')
        with self.assertRaises(ser.Reject):
            ser.build('abc')
        with self.assertRaises(ser.Reject):
            ser.build(None)
        result = {'functions': [('0x1', '0x2', 3, 4, 'ab', 5)], 'instructions': [('0x1', '0x2', 3, 'e8', 'call', '0x3')],
                  'roles': [('0x1', '0x2', 'key', 'key')], 'state': [('0x1', '0x2', 'state', '0x18', 'mov', 8)],
                  'literals': [('0x1', 0, '0x2', 3, '.rodata', 'bal')], 'ring': [('empty', '3,4', '2,4')],
                  'sampled': [(0, '0x1', 1, 'empty', -1, '-', 10, 21, 'tail', 'a,b', 'match')],
                  'controls': [('m', 'wrong_reconstruction', 3, 2)], 'paths': [('0x1', 1, 'tail', 'ok', 4)],
                  'ring_classes': [('empty', 3)], 'summary': {'cases': 3, 'ok': True}, 'measure': {'cases': 3}}
        files = ser.render(result)
        self.assertIn('summary.json', files)
        self.assertEqual(ser.tsv(('a', 'b'), [('x', 5)]), 'a\tb\nx\t5\n')
        for bad in (dict(result, functions=[('0x1',)]), dict(result, summary={'cases': 1.5}),
                    dict(result, sampled=[(0, '0x1', True, 'empty', -1, '-', 10, 21, 'tail', 'a', 'match')]),
                    {'functions': []}, dict(result, extra=[])):
            with self.assertRaises(ser.Reject):
                ser.render(bad)
        for header, rows in ((('a',), [(True,)]), (('a', 'b'), [('x',)]), ('a', [('x',)]), (('a',), 'x')):
            with self.assertRaises(ser.Reject):
                ser.tsv(header, rows)
        self.assertEqual(ser.main(42), 1)
        self.assertEqual(ser.main([42]), 1)

if __name__ == '__main__':
    unittest.main()
