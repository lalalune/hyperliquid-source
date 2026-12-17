"""Follow #115's real named writer, including vector growth and Arc creation."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'RE-012-node115-gossip-replay-bundles'))
from cases import inputs, Converter, load_image, KEY, ROOT as BUNDLES
from convert import RDI, words, SHA256


def encode(run,rows,height,digest):
    run.convert(rows)
    put = run.memory.put_bytes
    put(run.block+0x80,words(height))
    if digest is not None:
        put(run.block+0x58,b'\1'+digest)
    owner = run.machine.run(0x4e09ab0,{RDI:run.block})
    assert run.memory.bytes_at(owner,16)==words(1,1)
    read = run.memory.read
    n = read(owner+32,8)
    assert 0 < n <= read(owner+16,8)
    return run.memory.bytes_at(read(owner+24,8),n)


if __name__=='__main__':
    run = Converter(load_image())
    results = []
    base = (BUNDLES/'writer.jsonl').read_text().splitlines()
    for i,rows in enumerate(inputs()):
        try:
            ordinary = encode(run,rows,123,None)
            assert ordinary.hex()==json.loads(base[i])[4]
            digest = bytes([i])+KEY[1:]
            hashed = encode(run,rows,121,digest)
            results.append(hashed.hex()+'\n')
        except Exception:
            print('case',i,hex(run.pc))
            raise
    path = ROOT/'hashed.hex'
    if sys.argv[1:]==['--write']:
        path.write_text(''.join(results))
    assert path.read_text()==''.join(results)
    print(SHA256,len(results),'absent and hashed pairs',run.machine.steps,'steps',
          len(run.machine.seen),'visited')
