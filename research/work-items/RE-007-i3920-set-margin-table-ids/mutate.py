#!/usr/bin/env python3
"""Change one rule of DexRegistry::set_margin_table_ids at a time; the oracle replay must fail each time.

Works on a temporary copy of dex-registry. Run from the repository root:
    python3 -B research/work-items/RE-007-i3920-set-margin-table-ids/mutate.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AUTH = """        self.authorize_hip3_action(pdi, Hip3DeployAction::SetMarginTableIds, caller)
            .map_err(E::Registry)?;
"""
LOOKUP = """            if id >= FIRST_CUSTOM_ID && !tables.contains(id) {
                return Err(E::UnknownTable(previous));
            }
"""
EMPTY = """            if (records[index].key == 0) != (id == 0) {
                return Err(E::EmptyTable);
            }
"""
MUTANTS = [
    ('lookup from 49 on', 'FIRST_CUSTOM_ID: u32 = 50', 'FIRST_CUSTOM_ID: u32 = 49'),
    ('lookup from 51 on', 'FIRST_CUSTOM_ID: u32 = 50', 'FIRST_CUSTOM_ID: u32 = 51'),
    ('unknown table accepted', LOOKUP, ''),
    ('status holds the unknown ID', 'E::UnknownTable(previous)', 'E::UnknownTable(Some(id))'),
    ('status holds the first ID', 'previous = Some(id);', 'previous = previous.or(Some(id));'),
    ('no authorization', AUTH, ''),
    ('permission of another action', AUTH, AUTH.replace('SetMarginTableIds', 'SetMarginModes')),
    ('empty table accepted', EMPTY, ''),
    ('empty table refused over an empty one', EMPTY, EMPTY.replace('(records[index].key == 0) != (id == 0)', 'id == 0')),
    ('only the new table may be empty', EMPTY,
     EMPTY.replace('(records[index].key == 0) != (id == 0)', 'records[index].key == 0 && id != 0')),
    ('only the first entry written', 'in found.into_iter().zip(ids)', 'in found.into_iter().zip(ids).take(1)'),
]


def main():
    with tempfile.TemporaryDirectory(dir=os.environ.get('MUTATE_DIR')) as tmp:
        tmp = Path(tmp)
        shutil.copytree(ROOT / 'src/dex-registry', tmp / 'src/dex-registry',
                        ignore=shutil.ignore_patterns('target', 'identity'))
        manifest = tmp / 'src/dex-registry/Cargo.toml'
        manifest.write_text(manifest.read_text().replace('path = "../', 'path = "%s/' % (ROOT / 'src')))
        packet = Path(__file__).resolve().parent.relative_to(ROOT)
        (tmp / packet).mkdir(parents=True)
        shutil.copy(ROOT / packet / 'oracle.tsv', tmp / packet)
        source = tmp / 'src/dex-registry/src/registry/margin_table_ids.rs'
        text = source.read_text()
        env = {**os.environ, 'CARGO_TARGET_DIR': str(tmp / 'target'), 'CARGO_INCREMENTAL': '0'}

        def run(changed):
            source.write_text(changed)
            return subprocess.run(['cargo', '+1.95.0', 'test', '-j4', '--offline', '--manifest-path', str(manifest),
                                   '--test', 'set_margin_table_ids_emulated'], env=env, capture_output=True, text=True)
        first = run(text)
        if first.returncode:
            sys.exit('the unchanged crate fails:\n' + first.stdout + first.stderr)
        print('unchanged: ok')
        failed = 0
        for name, old, new in MUTANTS:
            if text.count(old) != 1:
                sys.exit('%s: the source text occurs %d times' % (name, text.count(old)))
            got = run(text.replace(old, new))
            line = next((l for l in got.stdout.splitlines() if l.startswith('assertion')), '')
            detected = got.returncode and 'test result: FAILED' in got.stdout
            failed += bool(detected)
            print('%-38s %s %s' % (name, 'detected' if detected else 'NOT DETECTED', line.strip()[:110]))
        print('%d/%d detected' % (failed, len(MUTANTS)))
        sys.exit(failed != len(MUTANTS))


if __name__ == '__main__':
    main()
