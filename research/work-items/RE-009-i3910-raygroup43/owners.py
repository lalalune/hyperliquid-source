"""Replay the eight ABCI child placements with both ownership imports."""
from hashlib import sha256
from pathlib import Path
import os
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
OWNERS = Path('research/work-items/RE-001-node115-function-owners')


def run(proposal):
    with tempfile.TemporaryDirectory() as tmp:
        view = Path(tmp).resolve()
        # Keep the original two inputs in a private Python import directory.
        # The newer ledger appended transfers and now follows move chains.
        script = OWNERS / 'moved.py'
        ledger = OWNERS / 'moved-windows.tsv'
        (view / OWNERS).mkdir(parents=True)
        (view / script).write_bytes(script.read_bytes())
        with ledger.open('rb') as source:
            (view / ledger).write_bytes(source.read(190690))
        subprocess.run(['patch', '-p1', '-s', '-R', '-f', '--fuzz=0'], cwd=view,
                       input=(HERE / 'owner.patch').read_bytes(), check=True)
        for row in (HERE / 'INPUTS.sha256').read_text(encoding="utf-8").splitlines():
            digest, name = row.split('  ', 1)
            path = Path(name)
            if path in (script, ledger):
                path = view / path
            if sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError('pinned input changed ' + name)
        command = [sys.executable, '-B', str(HERE / 'compare.py'), '--proposal']
        old = view / 'old.json'
        subprocess.run(command + [str(old)], env=dict(os.environ, PYTHONPATH=str(view / OWNERS)),
                       check=True)
        subprocess.run(command + [str(proposal)], env=dict(os.environ, PYTHONPATH=''), check=True)
        if old.read_bytes() != proposal.read_bytes():
            raise ValueError('ownership import changed the child proposals')
        print('Same eight child proposals with original and current ownership imports',
              sha256(proposal.read_bytes()).hexdigest())


if __name__ == '__main__':
    run(Path(sys.argv[1]))
