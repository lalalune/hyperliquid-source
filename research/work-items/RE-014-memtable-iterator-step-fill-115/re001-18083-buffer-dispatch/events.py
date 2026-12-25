"""Compare only reviewed StepFill files with statically decoded call sites."""
import hashlib
import runpy
import sys
from pathlib import Path

from routes import BUFFER, OTHER, READER, SHA, check, load, routes, trace

BASE = "a33e619260223998f60792fea7a1eae54d9ad70a7e7f9c87d44828411aaca5ba"
PATCH = "d72f81b975fe2f8e7026e19e5d826f81e97d4546c3ece89466a6253e52587886"
CURRENT = "851776cd801465e374f7a397f4f3aa42445e3bf4e7141965295d9904780f7edf"
NAMES = {0x5f087f5: "inner_advance", 0x5f087ff: "inner_valid",
         0x5f0890b: "predicate", 0x5f0896f: "reader", 0x5f089ed: "report",
         BUFFER: "default_buffer", OTHER: "provider",
         READER: None, 0x5f08870: None}  # reader input and internal decoder


def reader_path(code, error, default):
    # Valid, nonzero width, known predicate, initial status zero, no old detail.
    return trace(code, 0x5f087ee, {
        0x5f0880c: True, 0x5f088a9: False, 0x5f088b1: True,
        0x5f08954: False, 0x5f089ae: True, 0x5f089ca: not error,
        0x5f08823: False, 0x5f0882d: False, 0x5f08837: error,
        0x5f08844: not default, 0x5f08863: True,
    })


def compare(code, path):
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    assert digest in (BASE, PATCH, CURRENT)
    model = runpy.run_path(path)["StepFill"]
    print("RE-001 #18083 node115", SHA, "model", digest)
    mismatches = 0
    for case in ("issue", "127", "128", "predicate", "override", "invalid",
                 "reader", "reader_override", "reader_error"):
        width = int(case.startswith("reader"))
        error = case == "reader_error"
        known = case != "predicate"
        valid = case != "invalid"
        default = not case.endswith("override")
        length = int(case) if case.isdigit() else 5
        buf = {5: b"\x05hello", 127: b"\x7f" + bytes(127),
               128: b"\x80\x01" + bytes(128)}[length]
        calls = (reader_path(code, error, default) if width else
                 routes(code, known, default, length < 128, valid))
        assert calls.count(READER) == width
        expected = [NAMES[a] for a in calls if NAMES[a]]
        observed = []
        at_entry = []

        def callback(name, value):
            def record():
                observed.append(name)
                if name == "default_buffer":
                    at_entry.append(m.events.copy())
                return value
            return record

        values = dict(inner_advance=None, inner_valid=valid, predicate=True,
                      reader=(int(error), 0, None), report=None,
                      provider=(17, 3), default_buffer=buf)
        m = model(width=width, predicate_known=known, provider_default=default,
                  **{k: callback(k, v) for k, v in values.items()})
        result = m.run()
        pair = (1 + int(length >= 128), length) if default else (17, 3)
        assert result == ((False, None) if error or not valid else (True, (*pair, 256)))
        assert observed == expected
        omitted = digest == BASE and BUFFER in calls
        assert m.events == (expected[:-1] if omitted else expected)
        assert at_entry == ([m.events] if BUFFER in calls else [])
        mismatches += int(m.events != expected)
        print(case, *map(hex, calls), "callbacks", observed, "events", m.events,
              "entry", at_entry, "result", result)
    assert mismatches == (5 if digest == BASE else 0)
    print("event mismatches", mismatches, "/ 9")
    for bad in (None, 7, b""):
        kw = {} if bad is None else {"default_buffer": bad if bad == 7 else lambda: bad}
        m = model(inner_advance=lambda: None, inner_valid=lambda: True, **kw)
        try:
            m.run()
        except ValueError as exc:
            assert str(exc) == ("empty buffer" if bad == b"" else "default_buffer callee is required")
            extra = ["default_buffer"] if bad == b"" and digest in (PATCH, CURRENT) else []
            assert m.events == ["inner_advance", "inner_valid"] + extra
            print("model-only refusal", repr(bad), str(exc), m.events)
        else:
            raise AssertionError(bad)


if __name__ == "__main__":
    code = load()
    check(code)
    for path in sys.argv[1:] or ["tools/memtable_iterator_step_fill_115.py"]:
        compare(code, path)
