"""Observe the initial-list warning in the parent packet's static #115 schedules."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plans import WORDS, scenarios
from search import F, HERE, RDI, RSI, SHA256, Search, load_image


class RetryTrace(Search):
    stop_after = None

    def step(self, op):
        if op.va == 0x5a85420:
            regs = self.machine.regs
            assert regs[RDI] == 0x43460d
            args = self.memory.read(regs[RSI] + 32, 8)
            message = self.memory.read(args, 8)
            if message != 0x93ad58:
                raise ValueError(f'wrong retry message at {message:#x}')
            assert self.memory.read(args + 8, 8) == 127
            assert self.memory.read(F + 0x268, 8) == 0
            self.events.append('refill')
        if op.va == 0x5a85301:
            assert self.events[-1] == 'refill'
            if self.stop_after and self.events.count('refill') == self.stop_after:
                raise StopIteration
        return super().step(op)


run = RetryTrace(load_image())
if sys.argv[1:] == ['--controls']:
    print(SHA256)
    for mapping in (None, [(6, 0)], [(6, 1)]):
        print(mapping, run.search([([1, 2], 1, 0)], ['fms'], 1, 1, mapping=mapping))
    # Change only the in-memory displacement of the retry message LEA.
    run.set_code_patch({0x5a853b1: 0xa4})
    try:
        run.search([([1], 0, 0)], ['ms'], 1)
        raise AssertionError('corrupted message passed')
    except ValueError as error:
        assert str(error) == 'wrong retry message at 0x93ad59'
        print('rejected', error)
    finally:
        run.set_code_patch({})
    run.stop_after = 3
    try:
        run.search([([], 1, 0)], [''], 1)
        raise AssertionError('unexpected return')
    except StopIteration:
        assert run.events == ['snapshot', 'refill', 'refill', 'refill']
        print('stopped at third empty refill', run.events)
    sys.exit()

rows = (HERE / 'decisions.tsv').read_text().splitlines()[1:]
positions = []
for row, case in zip(rows, scenarios(), strict=True):
    *args, choice = case
    events = run.search(*args, WORDS[choice]).split(',')
    assert [e for e in events if e != 'refill'] == row.split('\t')[-1].split(',')
    positions.append([i for i, e in enumerate(events) if e == 'refill'])
print(SHA256, len(rows), 'schedules,', sum(map(len, positions)), 'warnings,',
      positions.count([]), 'schedules without warnings')
for i in range(0, len(rows), 16):
    print(' '.join(','.join(map(str, p)) or '-' for p in positions[i:i + 16]))
