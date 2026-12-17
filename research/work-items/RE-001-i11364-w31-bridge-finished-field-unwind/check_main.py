#!/usr/bin/env python3
"""MIT. Build the selected bridge probe against a pinned fetched-main source snapshot."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('replay', HERE / 'replay.py')
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
ROOT = replay.ROOT
REF = '22c136c024d583586506aed02c782544d0a8651d'


def main():
    import os
    os.environ['CARGO_BUILD_JOBS'] = '2'
    write = '--write' in sys.argv[1:]
    expected = json.loads((HERE / 'measurements.json').read_text())
    archive = subprocess.check_output(['git', 'archive', REF, 'src'], cwd=ROOT)
    spec = importlib.util.spec_from_file_location('main_bridge', replay.PRIOR / 'verify.py')
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    with tempfile.TemporaryDirectory(prefix='w31-main-', dir=ROOT / 'work') as temp:
        scratch = Path(temp)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(scratch, filter='data')
        bridge.ROOT = scratch
        body, relocations = bridge.compile_field(scratch / 'build')
        obj = (scratch / 'build/probe.o').read_bytes()
        raw, cie, binding, extracted = replay.object_frame(obj)
        replay.require(body == extracted and replay.sha(body) == expected['object_body_sha256'], 'latest body differs')
        replay.require(relocations == expected['body_relocations'], 'latest body relocations differ')
        replay.require(raw.hex() == expected['object_fde_hex'], 'latest FDE differs')
        replay.require(cie.hex() == expected['object_cie_hex'], 'latest CIE differs')
        replay.require(binding == expected['object_binding'], 'latest object record binding differs')
    def command(args):
        return subprocess.check_output(args, cwd=ROOT, text=True).strip()
    changes = command(['git','diff','--name-only', REF, replay.BASE, '--', *expected['input_sha256']]).splitlines()
    search = ['git','grep','-il','-e','293ece0','-e','44f7d10','-e','5b684f0',
              '-e','43248864','-e','72318224','-e','95847664',REF,'--','research/work-items']
    hits = command(search).splitlines()
    # The read-only probe/comparison logic must agree with main too.
    relevant = [str(p.relative_to(ROOT)) for p in [replay.PRIOR/'probe.rs', replay.PRIOR/'verify.py',
                 replay.PRIOR.parent/'RE-011-node115-bridge-identity-batch-10/verify.py',
                 replay.PRIOR.parent/'RE-011-node115-bridge-identity-batch-11/verify.py',
                 ROOT/'src/bridge/src/tracker_field.rs', ROOT/'tools/fde_extents.py',
                 ROOT/'tools/elf_index.py', ROOT/'tools/byte_progress.py']]
    replay.require(not command(['git','diff','--name-only',REF,replay.BASE,'--',*relevant]), 'selected source/comparator drift')
    result = dict(base_commit='ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf', fetched_main_commit=REF,
                  main_source_tree=command(['git','rev-parse',REF+':src']),
                  source_archive_command=['git','archive',REF,'src'],
                  source_archive_sha256=hashlib.sha256(archive).hexdigest(),
                  input_count=len(expected['input_sha256']), changed_existing_inputs=changes,
                  selected_source_and_comparators_unchanged=relevant,
                  main_object_sha256=replay.sha(obj), main_body_sha256=replay.sha(body),
                  fresh_main_body_equal=True, fresh_main_relocations_equal=True,
                  fresh_main_fde_raw_equal=True, fresh_main_cie_raw_equal=True,
                  prior_address_search_command=search, prior_address_references=hits,
                  interpretation='Existing body comparisons, source/parent bindings or static attribution; no prior fresh-object unwind comparison for these three FDEs found. Search is not a whole-project unwind denominator.')
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if write:
        (HERE/'audit.json').write_text(encoded)
    replay.require((HERE/'audit.json').read_text()==encoded, 'main audit drift')
    print('PASS: fetched main '+REF+' fresh bridge body, relocations, FDE and CIE equal base measurements')
    print('Dependency input drift retained:', ', '.join(changes))


if __name__ == '__main__':
    main()
