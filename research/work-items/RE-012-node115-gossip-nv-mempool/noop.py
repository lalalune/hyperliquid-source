"""Keep the #115 MessagePack action decoder and JSON action serializer."""
from observe import Mempool, HERE, load_image, span, bundle


class Action(Mempool):
    def __init__(self,im):
        super().__init__(im)
        # bcmp@GLIBC_2.2.5, used only for its zero/nonzero result.
        self.memory.statics[0x64df9f8] = 0x700000053
        self.machine.slots[0x700000053] = self.h_cmp
        self.machine.real.skip.remove(0x36b6980)
        del self.machine.calls[0x36b6980]

    def step(self,op):
        if op.va==0x5097a7a:
            return self.insn(op)
        return super().step(op)


def bodies():
    noop = b'\x81\xa4type\xa4noop'
    for suffix in (b'',b'\0',b'\xc1',b'\xff'*10):
        yield [noop+suffix]
    for s in (b'\x81\xa4type\xa4NOOP',b'\x81\xa4type\xa4Noop',b'\x91\xa4noop',
              b'\x80',b'',noop[:-1],b'\x82\xa4type\xa4noop\xa4type\xa4noop'):
        yield [s]
    yield [noop,noop]
    yield [noop,b'\x81\xa4type\xa4NOOP']
    yield [noop]*5


def actions(run,write=False):
    rows = ['raw\tbodies\ttag\tline\n']
    for values in bodies():
        data = bundle(*(span(body=s) for s in values))[:-65]+(bytes(31)+b'\1')*2+b'\x1b'
        result = run.fixture(data)
        rows.append('\t'.join([data.hex(),','.join(v.hex() for v in values),result[0],result[3]])+'\n')
    path = HERE/'actions.tsv'
    raw = ''.join(rows)
    if write:
        path.write_text(raw)
    assert path.read_text()==raw
    return len(rows)-1


if __name__=='__main__':
    print(actions(Action(load_image()),True))
