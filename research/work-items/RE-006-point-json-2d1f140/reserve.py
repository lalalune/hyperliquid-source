"""Check a second codegen partition, including the directly called reserve helper."""
from pathlib import Path
import sys

sys.path.insert(0,'research/work-items/RE-006-twap-duration-391ac90')
from writers import Target, SHA, census, sha

def build(run):
    funcs = {}
    for path in sorted(Path('work/i83/point-reserve-'+run+'/release/deps').glob('hyp-*.hyp.*rcgu.o')):
        for fn in census.Obj(path).funcs:
            funcs[fn[0]] = fn
    point, = [f for name,f in funcs.items() if '..Point$GT$9serialize' in name]
    by_offset = {i:s.name for i,k,s,add in point[2]}
    names = {by_offset[i] for i in (365,449,511,550)}
    reserve, = names
    assert 'do_reserve_and_handle' in reserve
    helper = funcs[reserve]
    return point[1], helper[1], [(i,k,s.name,add) for i,k,s,add in helper[2]]

t = Target()
print(SHA)
raw, body, fields = build('a')
assert (raw, body, fields) == build('b')
print(len(raw), sha(raw), len(body), sha(body))
assert raw == Path(sys.argv[1],'raw.bin').read_bytes()
print(fields)
for a in (0x231e050, 0x43bd910, 0x5963a10):
    result = census.byte_progress.compare(body,t.code(a),[dict(offset=i,kind=k,addend=ad) for i,k,_,ad in fields])
    assert result["relocation_qualified"]
    print(hex(a),result['raw_equal_bytes'],result['non_relocation_difference_offsets'][:10])
