"""Observe both post-call account images, including the interrupted one."""
from pathlib import Path
path=Path(__file__).resolve().parents[1]/'dex-interruption/probe.py'
src=path.read_text()
def edit(old,new):
    global src
    assert src.count(old)==1
    src=src.replace(old,new)
edit('    events = []','''    events = []
    # Untouched DEX images prior to any mapper call.
    state = [[100,100,0,1000] for _ in range(2)]
    stopped = []''')
edit("            events.append(('stop', i, stale))",'''            stopped.append(i)
            state[i]=[stale[k] for k in ('cross','isolated','after','aggregate')]
            events.append(('stop', i, stale))''')
edit("        events.append(('return', header, row[1]))",'''        words=list(map(int,row[1].split()))
        assert words[4]==2
        # The parent checks secondary bytes against the original on success.
        state[i][:2]=[words[17],words[23]]
        events.append(('return', header, row[1]))''')
edit("    print('stop', stop,",'''    print('target',*(stopped or [2]),*lengths_now(),*state[0],*state[1])
    print('stop', stop,''')
exec(compile(src,str(path),'exec'))
