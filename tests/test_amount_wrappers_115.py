"""Tests for tools/amount_wrappers_115.py decimal scaler model.

Run with pytest, or directly:
``python3 tests/test_amount_wrappers_115.py`` prints ALL TESTS PASSED.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from amount_wrappers_115 import Error, half_up, range_controls, scaler_model
import amount_wrappers_115 as subject


def test_scaler_in_width_words():
    assert scaler_model(0, 5, 0, 0, 2, 0) == ("ok", 5)
    # Widest legal u32 mantissa limb still scales.
    assert scaler_model(0, 0xFFFFFFFF, 0, 0, 2, 0) == ("ok", 0xFFFFFFFF)
    # Sign bit is the top bit of the u32 flags word: negative, not refused.
    assert scaler_model(0x80000000, 5, 0, 0, 2, 0) == ("err",)
    assert half_up(0, 5, 0, 0, 0) == ("ok", 5)


def test_scaler_refuses_wider_than_u32_fields():
    # flags/lo/mid/hi are the four u32 words of the 16-byte decimal
    # (make_machine stores each with size 4). A wider spelling must
    # be refused, not leak into the next limb / past the sign bit:
    # before the fix lo=2**32 returned ("ok", 4294967296) and
    # flags=2**32 returned ("err",) via the sign check.
    for args in ((1 << 32, 5, 0, 0), (0, 1 << 32, 0, 0),
                 (0, 0, 1 << 32, 0), (0, 0, 0, 1 << 32)):
        for model in (scaler_model, half_up):
            try:
                model(*args, 2, 0) if model is scaler_model else model(*args, 0)
            except Error:
                pass
            else:
                raise AssertionError("%s accepted %r" % (model.__name__, args))


def test_range_controls_detected():
    rows = range_controls()
    assert rows and all(detected for _label, detected in rows), rows


def test_half_up_refuses_noncanonical_decimal():
    # half_up models the same 16-byte decimal as scaler_model, so the
    # canonical-domain refusal must apply there too: before the fix a
    # reserved flags bit scaled as if absent (half_up(1, 5, 0, 0, 0)
    # == ("ok", 5)) and a scale of 29 -- past the decimal's 28-digit
    # domain -- silently rounded to zero, while scaler_model raised
    # Error for both. The widest canonical scale still scales.
    for flags in (1, 0x7f00ffff, 29 << 16, 0x80000001):
        try:
            half_up(flags, 5, 0, 0, 0)
        except Error:
            pass
        else:
            raise AssertionError("half_up accepted flags %#x" % flags)
    assert half_up(28 << 16, 5, 0, 0, 0) == ("ok", 0)
    assert half_up(0, 5, 0, 0, 0) == ("ok", 5)


def test_model_respelled_case_fields_refused():
    from amount_wrappers_115 import model

    class Resp(str):
        pass

    dec = (0, 5, 0, 0)
    table = [(i, i + 6) for i in range(24)]
    pairs = [(0, 1)] * 40
    cases = [
        ("const6", {Resp("dec"): dec}),
        ("digits", {"dec": dec, Resp("digits"): 6}),
        ("pair", {"dec": dec, Resp("index"): 0,
                  "pairs": pairs, "table": table}),
        ("pair", {"dec": dec, "index": 0,
                  Resp("pairs"): pairs, "table": table}),
        ("asset", {"dec": dec, Resp("asset"): 30001,
                   "sizes": [1] * 40}),
        ("asset", {"dec": dec, "asset": 30001,
                   Resp("sizes"): [1] * 40}),
    ]
    for kind, case in cases:
        try:
            model(kind, case)
        except Error:
            pass
        else:
            raise AssertionError("respelled %s case field accepted" % kind)
    # Fields on arms that never read them stay unread.
    assert model("const6", {"dec": dec, Resp("digits"): 6}) == \
        model("const6", {"dec": dec})
    assert model("digits", {"dec": dec, "digits": 6,
                            Resp("pairs"): pairs}) == \
        model("digits", {"dec": dec, "digits": 6})


def test_model_pair_table_bytes_refuse_wider_than_u8():
    from amount_wrappers_115 import model

    dec = (0, 5, 0, 0)
    pairs = [(0, 1)] * 40
    table = [(i, i + 6) for i in range(24)]
    case = {"dec": dec, "index": 0, "pairs": pairs, "table": table}
    assert model("pair", case) == (418, 50000000)
    # Widest legal byte spellings still model.
    wide = list(table)
    wide[0] = (0, 255)
    wide[1] = (255, 7)
    assert model("pair", dict(case, table=wide)) == (418, 50000000)
    # quote/base are single bytes at +0x48/+0x49 of each table
    # record: before the fix a +256 respelling of both reached
    # fields returned the same ("ok") result, and base=263 alone
    # returned the scale-error tag instead of refusing.
    for at, entry in ((0, (256, 262)), (0, (0, 256)),
                      (1, (256, 263)), (1, (1, 263))):
        bad = list(table)
        bad[at] = entry
        if at == 0 and entry == (256, 262):
            bad[1] = (1, 263)
        try:
            model("pair", dict(case, table=bad))
        except Error:
            pass
        else:
            raise AssertionError("table byte wider than u8 accepted: %r" % (bad,))



def test_deleted_module_fields_refused():
    cases = [('BOUND', lambda: subject.scaler_model(0, 5, 0, 0, 2, 0)),
             ('Error', lambda: subject.scaler_model(0, 5, 0, 0, 2, 0)),
             ('_exact_word', lambda: subject.scaler_model(0, 5, 0, 0, 2, 0)),
             ('cpu', lambda: next(subject.lcg(1))),
             ('OK', lambda: subject.wrap_model(('ok', 1), False)),
             ('ARRAY_LEN', lambda: subject.model('const6', {'dec': (0, 5, 0, 0)})),
             ('hashlib', lambda: subject.run('/tmp')),
             ('json', lambda: subject.run('/tmp')),
             ('WRAPPERS', lambda: subject.byte_mutants(b''))]
    for field, call in cases:
        saved = getattr(subject, field)
        delattr(subject, field)
        try:
            try:
                call()
            except ValueError as exc:
                assert 'missing field' in str(exc)
            else:
                raise AssertionError('deleted %s accepted' % field)
        finally:
            setattr(subject, field, saved)


def test_model_assetrec_wrapper_kind():
    # w5 (0x3c42660) is registered in WRAPPERS with kind assetrec and
    # every other path accepts that kind, so model() must model it with
    # the asset rule instead of refusing the kind outright. Without
    # this, run() raises on w5 before comparing model against bytes.
    from amount_wrappers_115 import model
    base = {"dec": (0, 5, 0, 0), "asset": 30001, "sizes": [1] * 40}
    assert model("assetrec", base) == (418, 500000)
    assert model("assetrec", dict(base, dec=(0, 0, 0, 0))) == (173, None)
    assert model("assetrec", dict(base, asset=20001)) == "panic"
    assert model("assetrec", dict(base, sizes=[7] * 40)) == "panic"
    assert model("assetrec", base, "div_1000") == "panic"
    for name, entry, kind in subject.WRAPPERS:
        case = subject.battery(kind, 1)[0]
        assert model(kind, case) == model(kind, case)


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


def main():
    for test in TESTS:
        test()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0



def test_refuses_malformed_input_0815():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    for bad in (['\ud800'], ['--out', '\ud800'], '\ud800', '--out', [123], 123):
        try:
            subject.main(bad)
        except Error:
            pass
        else:
            raise AssertionError('main accepted %r' % (bad,))
    try:
        subject.main(['--help'])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError('main --help did not exit')



def test_refuses_malformed_input_0745():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import amount_wrappers_115 as tool
    for bad in ('\ud800', '', None, 123, []):
        try:
            tool.run(bad)
        except tool.Error:
            pass
        else:
            raise AssertionError('run accepted %r' % (bad,))
    assert tool.range_controls() and all(d for _label, d in tool.range_controls())



def test_refuses_malformed_input_0715():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import amount_wrappers_115 as tool
    _dec = (0, 5, 0, 0)
    for fn, args in ((tool.make_machine, (None, '\ud800', {'dec': _dec})),
                     (tool.make_machine, (None, 'bogus', {'dec': _dec, 'asset': 30001, 'sizes': [1] * 40})),
                     (tool.make_machine, (None, 'const6', {'dec': ('\ud800', 5, 0, 0)})),
                     (tool.make_machine, (None, 'const6', {'dec': (0, 1 << 32, 0, 0)})),
                     (tool.make_machine, (None, 'const6', '\ud800')),
                     (tool.execute, (None, '\ud800', 'const6', {'dec': _dec})),
                     (tool.execute, (None, -1, 'const6', {'dec': _dec})),
                     (tool.execute, (None, 0, 'bogus', {'dec': _dec}))):
        try:
            fn(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('%s accepted %r' % (fn.__name__, args))
    assert tool.range_controls() and all(d for _label, d in tool.range_controls())



def test_refuses_malformed_input_0645():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import amount_wrappers_115 as tool
    class _M:
        def load(self, at, size):
            return tool.OK if size == 2 else 42
    class _Img:
        data = '\ud800'
        text_va = 0
        text_off = 0
    for fn, args in ((tool.read_result, (_M(), '\ud800', {})),
                     (tool.read_result, (_M(), 'bogus', {})),
                     (tool.read_result, (_M(), 'assetrec', {'asset': '\ud800'})),
                     (tool.execute_counted, (None, '\ud800', 'const6', {}, [0])),
                     (tool.execute_counted, (None, -1, 'const6', {}, [0])),
                     (tool.execute_counted, (None, 0, '\ud800', {}, [0])),
                     (tool.execute_counted, (None, 0, 'const6', {}, '\ud800')),
                     (tool.byte_mutants, (_Img(),))):
        try:
            fn(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('%s accepted %r' % (fn.__name__, args))
    assert tool.read_result(_M(), 'const6', {}) == (tool.OK, 42)



def test_refuses_malformed_input_0615():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import amount_wrappers_115 as tool
    for fn, args in ((tool.make_decimal, (tool.lcg(1), '\ud800')),
                     (tool.make_decimal, (tool.lcg(1), -1)),
                     (tool.make_decimal, (tool.lcg(1), 20)),
                     (tool.sample_row, ('\ud800', 1, 'const6', {'dec': (0, 5, 0, 0)}, 'panic', 3)),
                     (tool.sample_row, ('w1', -1, 'const6', {'dec': (0, 5, 0, 0)}, 'panic', 3)),
                     (tool.sample_row, ('w1', 1, '\ud800', {'dec': (0, 5, 0, 0)}, 'panic', 3)),
                     (tool.sample_row, ('w1', 1, 'const6', {'dec': ('\ud800', 5, 0, 0)}, 'panic', 3)),
                     (tool.sample_row, ('w1', 1, 'const6', {'dec': (0, 5, 0, 0)}, 'panic', -1))):
        try:
            fn(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('%s accepted %r' % (fn.__name__, args))
    assert tool.make_decimal(tool.lcg(7), 6) == tool.make_decimal(tool.lcg(7), 6)
    assert len(tool.make_decimal(tool.lcg(7), 19)) == 4
    assert tool.sample_row('w1', 1, 'const6', {'dec': (0, 5, 0, 0)}, 'panic', 3).startswith('w1\t1\t')



def test_refuses_malformed_input_0545():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import types
    import amount_wrappers_115 as tool
    _img = types.SimpleNamespace(text_va=0x1000, text_off=0x40)
    _data = bytes(0x50)
    for args in (('\ud800', _img, []), (_data, _img, [('\ud800', 0, 1)]),
                 (_data, _img, [(0x0fff, 0, 1)]), (_data, _img, [(0x1010, 0, 256)]),
                 (_data, _img, [(0x1010, -1, 1)])):
        try:
            tool.patch_bytes(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('patch_bytes accepted %r' % (args,))
    assert tool.patch_bytes(_data, _img, [(0x1000, 0, 7)])[0x40] == 7
    assert tool.patch_bytes(_data, _img, []) == _data
    # A file-backed byte immediately after .text is outside the wrapper.
    _img.text_size = 8
    assert tool.patch_bytes(_data, _img, [(0x1007, 0, 7)])[0x47] == 7
    try:
        tool.patch_bytes(_data, _img, [(0x1008, 0, 7)])
    except tool.Error:
        pass
    else:
        raise AssertionError('patch_bytes accepted the exclusive end of .text')



def test_refuses_malformed_input_0545_pr17336():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import amount_wrappers_115 as tool
    for fn, args in ((tool.make_case, ('\ud800', 7)), (tool.make_case, ('bogus', 7)),
                     (tool.make_case, ('const6', -1)), (tool.cases, ('const6', -1, 1000)),
                     (tool.cases, ('\ud800', 1, 1000)), (tool.battery, ('bogus', 2)),
                     (tool.battery, ('pair', -1))):
        try:
            fn(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('%s accepted %r' % (fn.__name__, args))
    assert len(list(tool.cases('const6', 3, 1000))) == 3
    assert len(tool.battery('assetrec', 2)) == 2
    assert tool.make_case('digits', 7) == tool.make_case('digits', 7)



def test_refuses_malformed_input_0515():
    # Malformed input passed unchecked, so the outcome carried
    # text that cannot be written as UTF-8 (or died raw)
    # instead of refusing the input itself.
    import types
    import amount_wrappers_115 as tool
    for fn, args in ((tool.lcg, ('\ud800',)), (tool.lcg, (-1,)),
                     (tool.zero, (types.SimpleNamespace(mem={}), '\ud800', 4)),
                     (tool.zero, (types.SimpleNamespace(mem={}), 0, -1)),
                     (tool.text_offset, (types.SimpleNamespace(text_va=0x1000, text_off=0x40), '\ud800'))):
        try:
            fn(*args)
        except tool.Error:
            pass
        else:
            raise AssertionError('%s accepted %r' % (fn.__name__, args))
    assert next(tool.lcg(7)) == next(tool.lcg(7))
    _m = types.SimpleNamespace(mem={})
    tool.zero(_m, 0x1000, 3)
    assert _m.mem == {0x1000: 0, 0x1001: 0, 0x1002: 0}
    assert tool.text_offset(types.SimpleNamespace(text_va=0x1000, text_off=0x40), 0x1010) == 0x50
if __name__ == "__main__":
    raise SystemExit(main())

def test_model_case_records_exact():
    from amount_wrappers_115 import model
    dec = (0, 5, 0, 0)
    table = [(i, i + 6) for i in range(24)]
    pairs = [(0, 1)] * 40
    assert model("pair", {"dec": dec, "index": 0, "pairs": pairs, "table": table}) == (418, 50000000)
    for kind, case in (("bogus", {"dec": dec, "asset": 30001, "sizes": [1] * 40}),
                       ("const6", {}),
                       ("pair", {"dec": dec, "index": 0, "pairs": [(-1, 23)] + pairs[1:], "table": table}),
                       ("pair", {"dec": dec, "index": 5, "pairs": [(0, 1)], "table": table}),
                       ("asset", {"dec": dec, "asset": 30001, "sizes": [True] * 40})):
        try:
            model(kind, case)
        except Error:
            pass
        else:
            raise AssertionError("malformed model case accepted")
