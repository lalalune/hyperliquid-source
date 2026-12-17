"""Cross session scenarios. Use only synthetic loopback addresses."""
from collections import Counter
import sys
from search import HERE, Search, load_image

WORDS = [
    (0,)*32,
    (1 << 63,)*32,
    (1 << 62, 1 << 63, 0xaaaaaaaaaaaaaaab, 0) + (1 << 63,)*28,
    ((1 << 64)-1, 0, 1 << 63, 0, 1 << 62) + (0,)*27,
]


def scenarios():
    for fixed in (0,1):
        for wait in (0,1):
            for choice in range(len(WORDS)):
                for i,roots in enumerate(([1], [1,2], [1,2,3], [1,2,1])):
                    for j, mapping in enumerate(([], [(6,0)], [(6,1)], [(6,0),(7,1)], [(6,1),(7,1)], None)):
                        split = (choice+i+j)%2
                        discover = int(j != 0)
                        config = (list(roots), discover, split)
                        next_config = config if fixed else ([4,5],1-discover,1-split)
                        plans = [('s','fs'), ('fs','s'), ('ms','ms'), ('fms','s'),
                                 ('fs','ms'),('mfs','fs')]
                        yield ([config, next_config],plans[j],fixed,wait,2 + ((i+j)%2),mapping,choice)
    for fixed in (0,1):
        for roots in ([1], [1,2,3]):
            for plan in ('s','ms','fffs','mmmms','ffmmfs'):
                yield ([(roots, 0, 1)],(plan,),fixed,1,2,None,2)


def tables(run, write=False):
    rows = ['fixed\twait\tchain\twords\tconfigs\tplans\tmapping\tevents\n']
    counts = Counter()
    for configs, plans, fixed, wait, chain, mapping, choice in scenarios():
        result = run.search(configs,plans,fixed,wait,chain,mapping,WORDS[choice])
        conf = ','.join(''.join(map(str,roots)) + f':{discover}:{split}'
                        for roots,discover,split in configs)
        entries = '-' if mapping is None else ','.join(f'{t}:{v}' for t,v in mapping) or 'empty'
        counts.update(event.split('.')[0].rstrip('1234567890') if not event.startswith('state')
                      else event for event in run.events)
        row = (fixed,wait,chain,choice,conf,','.join(plans),entries,result)
        rows.append('\t'.join(map(str,row))+'\n')
    path = HERE / 'decisions.tsv'
    text = ''.join(rows)
    if write:
        path.write_text(text)
    assert path.read_text() == text
    return dict(cases=len(rows)-1, **counts)


if __name__ == '__main__':
    print(tables(Search(load_image()),sys.argv[1:] == ['--write']))
