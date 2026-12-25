#!/usr/bin/env python3
"""Rust-side mutation controls. Each edit of src/bincode-fork must fail the named test; the source file is restored
afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/bincode-fork"
MUTANTS = (
    ('enc.rs', 'centuries truncate toward zero',
     'years.div_euclid(100)', 'years / 100'),
    ('enc.rs', 'year 1 to 1970 is one day longer',
     'days - 719_163', 'days - 719_164'),
    ('state_record.rs', 'set row: keys before the word',
     '        e.write_u64(self.word)?;\n        self.keys.encode(e)\n    }\n}\n\n/// One 64', '        self.keys.encode(e)?;\n        e.write_u64(self.word)\n    }\n}\n\n/// One 64'),
    ('state_record.rs', 'group row: keys before the values',
     '        self.values.encode(e)?;\n        self.keys.encode(e)', '        self.keys.encode(e)?;\n        self.values.encode(e)'),
    ('state_record.rs', 'nanoseconds left out',
     '        e.write_u32(self.nanoseconds)', '        Ok(())'),
    ('state_record.rs', 'tail sets swapped',
     '        self.first.encode(e)?;\n        self.second.encode(e)?;', '        self.second.encode(e)?;\n        self.first.encode(e)?;'),
    ('state_record.rs', 'absent map written as present',
     'None => e.write_u8(0)?', 'None => e.write_u8(1)?'),
    ('forward.rs', 'tag 9 written as 10',
     'e.write_u32(9)?;', 'e.write_u32(10)?;'),
    ('enc.rs', 'peer value before its flag',
     '        self.flag.encode(encoder)?;\n        encoder.write_u64(self.value)', '        encoder.write_u64(self.value)?;\n        self.flag.encode(encoder)'),
    ('enc.rs', 'status round before its fields',
     '        self.fields.encode(encoder)?;\n        self.round.encode(encoder)', '        self.round.encode(encoder)?;\n        self.fields.encode(encoder)'),
)
survivors = []
for path, name, a, b in MUTANTS:
    source = CRATE / "src" / path
    orig = source.read_text()
    assert orig.count(a) == 1, (name, orig.count(a))
    try:
        source.write_text(orig.replace(a, b))
        run = subprocess.run(["cargo", "test", "-j4", "--offline", "--locked", "--no-fail-fast", "--test", "envelope_emulation_115"],
                             capture_output=True, text=True, cwd=CRATE,
                             env={**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR", str(ROOT / "work/target"))})
    finally:
        source.write_text(orig)
    out = run.stdout + run.stderr
    if "could not compile" in out:
        raise SystemExit("mutant does not compile: %s\n%s" % (name, out))
    failed = sorted({line.split()[1] for line in out.splitlines() if line.startswith("test ") and "FAILED" in line} - {"result:"})
    print("%s: %s -> %s" % (path, name, "fails " + ", ".join(failed) if failed else "SURVIVED"))
    if not failed:
        survivors.append(name)
print("killed %d of %d Rust mutants" % (len(MUTANTS) - len(survivors), len(MUTANTS)))
sys.exit(1 if survivors else 0)
