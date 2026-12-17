"""Deterministic schedules of reader completions, polls and peer exits."""
from collections import Counter
import sys
from bus import Bus, HERE, load_image


def schedules():
    for wait in ['','p1 ','p2 q2 ','q2 p1 q1 ']:
        for sends in (0,1,2,16,999,1000,1001,1023,1024,1025,1026,1099,2047,2048,2049):
            n=min(1024,sends)
            yield f'{wait}t{sends} c p{n+1}'
        for last in ('a','b'):
            for n in (0,2,1023,1024,1025):
                yield f'{wait}t{n} {last}1 c q{min(1024,n+1)+1}'
    for n in (1,2,63,999,1000,1023,1024,1025,2050):
        for partial in (0,1,min(n,1024)):
            yield f't{n} p{partial} t1027 p1 t1 c q1025'
            left=max(0,min(n,1024)-partial-1)
            yield f't{n} p{partial} q1 t3 p{min(1024,left+3)+1} c p1'
    for kind in 'tba':
        for n in (0,1,2,1023,1024,1025,2051):
            yield f'{kind}{n} x {kind}1'
        for before in ('a','b'):
            yield f'{before}2 t1024 p2 x {kind}1'


def run_case(run,schedule):
    run.start()
    for command in schedule.split():
        assert not run.ended
        op=command[0]
        n=int(command[1:] or 1)
        if op in 'abt':
            for _ in range(n):
                run.send(op)
        elif op in 'pq':
            for _ in range(n):
                run.poll(1 if op=='p' else 2)
        elif op=='c':
            run.close()
        elif op=='x':
            run.cancel()
        else:
            raise ValueError(command)
    assert run.check()==0
    return run.events


def tables(run):
    rows=[]
    counts=Counter()
    for script in dict.fromkeys(schedules()):
        events=run_case(run,script)
        counts['sent']+=run.sent
        for event in events:
            key=event.rstrip('0123456789')
            counts[key]+=1
            if key=='lost':
                counts['overwritten_before_poll']+=int(event[4:])
        rows.append(script+'\t'+','.join(events)+'\n')
    path=HERE/'decisions.tsv'
    text=''.join(rows)
    if sys.argv[1:]==['--write']:
        path.write_text(text)
    assert path.read_text()==text
    return dict(schedules=len(rows),**counts)


if __name__=='__main__':
    print(tables(Bus(load_image())))
