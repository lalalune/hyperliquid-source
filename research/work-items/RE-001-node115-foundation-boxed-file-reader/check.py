"""Rebuild the base file reader for AbciStateDe and compare it with node 115. Usage: check.py --out DIR [--write]

The harness is the one of RE-009-node115-abci-config-readers; this packet only adds a fourth value type."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

READER = "2fu14read_from_file17h"
EXPECTED = {
    0x26A3610: (READER, "reader of AbciStateDe (hl-node unit)"),
    0x422E410: (READER, "reader of AbciStateDe (abci unit)"),
}

EXPECTED_README_MD_EXACT = ['# RE-001 · base file reader for AbciStateDe: two copies match', '', 'Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'The captured executable is only read statically. No gate changes.', '', '## Result (offline.log, records.json)', '', 'Two functions, 1,592 bytes. In both, all 700 bytes outside relocation fields are equal', '(709 of 796 raw-equal).', '', '| node | bytes | compiled function |', '| --- | ---: | --- |', '| 0x26a3610 | 796 | read_from_file::<AbciStateDe> |', '| 0x422e410 | 796 | read_from_file::<AbciStateDe>, second copy |', '', 'The bodies come from rustc object files before linking. The comparison and binding rules are those of', 'RE-009-node115-abci-config-readers, whose harness.py this packet imports unchanged: literals must be equal', 'byte for byte, and calls and other data must map one to one. The census over every FDE of 796 bytes', 'returns exactly these two addresses.', '', '## Source', '', 'probe/ is the RE-009 probe with one more instantiation in app/src/main.rs: AbciStateDe, a struct with one', 'field `exchange: Box<Snapshot>`. The generic read_from_file in probe/fu is unchanged. The probe also still', 'reproduces the three RE-009 bodies (census lines in offline.log). Those are not credited here.', '', '## Observations (obs.py, offline.log)', '', '- The JSON visitor 0x1f3d760, reached through serde_json::from_str 0x1d74270 from both readers, reports', '  `struct AbciStateDe with 1 element` and compares one 8-byte field name, `exchange`.', '- The MessagePack decoder result has Ok tag 9 and a one-word value. The reader returns its result in two', '  registers (tag, word), so the value is 8 bytes.', '- Callers (work notes, not in the log): 0x26a3610 from 0x2adceef and 0x2cc1249 (both unregistered;', '  0x2adceb9 builds the ABCI state data path first). 0x422e410 from abci_state_load_and_init 0x3c13520,', '  the ABCI restore unwrap 0x564a680, 0x2ae4f0b and 0x2cdf007.', '', '## Inferences', '', '- A plain `Box<Snapshot>` value type gave a 1,015-byte reader in a first build (not kept in the log),', '  because Box::deserialize is then inlined into the reader. With the single-field struct the box is', '  made inside the visitor, the reader calls the MessagePack decoder once, and it matches.', '- The windows are credited to foundation, like the RE-009 instances: the generic is the base crate file', '  reader. The value type belongs to the ABCI state loader.', '', '## Limits', '', '- Snapshot (the boxed type) is a stand-in. Only the route (one boxed field) is fixed by the compared code.', '- expand and is_file are stand-ins, as in RE-009. The decoders 0x1b44f30, 0x1d74270 and 0x1f3d760 are', '  not compared here.', '', '## Reproduce', '', '    python3 -B research/work-items/RE-001-node115-foundation-boxed-file-reader/check.py --out SCRATCH_DIR', '    python3 -B research/work-items/RE-001-node115-foundation-boxed-file-reader/obs.py', '    python3 -m unittest tests/test_foundation_boxed_file_reader_115.py']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c9cde051b9df785896346ec0cbdbe4635b69e821dde3bb30a4b5548a490732b8  README.md', '4007be456f32455082251f2a5c3db7183a34e6ea107626fde16109b822dd8097  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '9188eac0e17845936b57eca841edd596c00604a2a8077ecb85df0895639cd6e8  obs.py', '7e6e8456915464b36e852f8b3e8cf436c112d34edf79b2934c6c5ba6e223729a  offline.log', 'a42ec9c8a34f24be0cca6078b48891089e2c37248750091c17683cc2b1bf4429  probe/Cargo.lock', '36f542e219fdce75de075bc4ae0ebf4f3d61d0b3092802014c6b84460c9a10a7  probe/Cargo.toml', '3440c3920f2c156d968be9f6f0ccd96b3ceafff23877967e044c5b3417dbb576  probe/app/Cargo.toml', '85157e654dd8fa57726f14d9207d32228a553c89bcf5c26e731fcaa5200fda5c  probe/app/src/main.rs', '1e1ffb26c7fb361997e95ae431883dc5cc80c704acb4c903c5bddf09620ef33b  probe/fu/Cargo.toml', 'd4baa2f001784f82d94a835126202158bb064b431c7fe57ac558a8639f618fbd  probe/fu/src/lib.rs', 'b30f5f4032b7c41601e81900424c6ff7a59f9a4090595988ba5161fc036bb733  records.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    harness.main(HERE, EXPECTED)
