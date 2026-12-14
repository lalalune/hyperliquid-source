"""Shared logical dates for Rust, packed input for static comparison."""
from datetime import datetime, timedelta
import json
import random
import struct
from replay import Timing, require

ZERO = bytes(12)
LABELS = {0: 'I', 0x260: 'B', 0x4c0: 'A'}


def timestamp(date, nanos=0):
    # The daycount-date probe at 0x1628f50 establishes this word layout.
    y = date.year % 400
    first = 365*y + (y+3)//4 - (y+99)//100 + (y+399)//400
    leap = y % 4 == 0 and (y == 0 or y % 100 != 0)
    flags = (0 if leap else 8) | ((first+3)%7+1)
    day = (date.year << 13) | (date.timetuple().tm_yday << 4) | flags
    sec = date.hour*3600 + date.minute*60 + date.second
    shown = date.isoformat(timespec='seconds')
    if nanos >= 10**9:
        require(date.second == 59, 'invalid leap input')
        shown = shown[:-2] + '60'
    fraction = nanos % 10**9
    if fraction:
        digits = 9 if fraction%1000 else 6 if fraction%1000000 else 3
        shown += '.' + f'{fraction:09d}'[:digits]
    return (shown, struct.pack('<III',day,sec,nanos))


def cases():
    empty = ('-', ZERO)
    new_day = datetime(2024,3,1)
    def shift(ns):
        secs, frac = divmod(ns, 10**9)
        return timestamp(new_day+timedelta(seconds=secs),frac)

    edges = [-86401*10**9, -61*10**9, -10**9-1, -10**9, -999999999, -1, 0,
             1, 999, 1000, 1000000, 999999999, 10**9, 59999999999, 60000000000,
             60000000001, 61000000000, 86400*10**9+1]
    yield empty, empty, shift(-1), shift(1), True
    yield empty, empty, shift(1), shift(-1), False
    for i, delta in enumerate(edges):
        for j, end in enumerate(edges):
            for flag in [True,False]:
                previous = empty if i == 0 else shift(edges[(i+j) % len(edges)])
                yield previous, shift(0), shift(delta), shift(end), flag
    leap = datetime(2016,12,31,23,59,59)
    times = [timestamp(leap,n) for n in (0,999999999,10**9,1250000000,1999999999)]
    times.extend([timestamp(leap+timedelta(seconds=1)),timestamp(datetime(1900,3,1)),
                  timestamp(datetime(2000,2,29)),timestamp(datetime(2400,2,29))])
    for start in times:
        for end in times:
            yield end, start, end, end, True
    rng = random.Random(115)
    def anywhere():
        day = datetime(1970,1,1)+timedelta(seconds=rng.randrange(-50_000_000_000,200_000_000_000))
        return timestamp(day,rng.randrange(10**9))
    for i in range(512):
        yield anywhere(), anywhere(), anywhere(), anywhere(), i % 3 != 1


def row(index, case):
    words = (index % 4, (1<<64)-1-index, (1<<40)+index)
    previous, start, block, end, flag = case
    data = [v[0] for v in (previous,start,block,end)] + [str(int(flag)),*map(str,words)]
    return ' '.join(data), struct.pack('<QQQ',*words)


def replay(m, index, case):
    previous, start, block, end, flag = case
    _, prefix = row(index,case)
    descriptor = prefix + block[1]
    enabled, error = index%3 != 0, index%3 == 2
    anchor = ZERO
    trace = []
    pairs = []
    for current in (previous,start):
        if current[1] != ZERO:
            events, saved = m.begin(anchor,current[1])
            require(saved == current[1], 'begin publication')
            if anchor != ZERO:
                pairs.append((current[1],anchor))
                require(len(events)==1 and events[0][0]==0 and m.pairs == pairs, 'interval')
            else:
                require(not events and not m.pairs, 'first observation')
            trace.extend(events)
            anchor = saved
    events, record = m.finish(anchor,descriptor,end[1],flag,enabled,error)
    required = ['clock']
    diffs = []
    if anchor != ZERO:
        if flag:
            required.append(0x260)
            if struct.unpack('<iII',block[1]) <= struct.unpack('<iII',anchor):
                diffs.append((anchor,block[1]))
        diffs.append((end[1],anchor))
        required.extend([0x4c0,'handoff'])
        if enabled:
            required.extend(['writer','flush'])
            if error:
                required.append('drop')
    require(required == [v if isinstance(v,str) else v[0] for v in events], 'finish event order')
    require(m.pairs == diffs, 'timestamp arguments')
    trace.extend(events)
    metrics = [[LABELS[k],bits] for k,bits in (e for e in trace if isinstance(e,list))]
    if anchor == ZERO:
        require(record is None, 'absent anchor')
        return metrics, None, trace
    require(record[:24]==prefix and record[32:]==block[1]+anchor, 'metadata at handoff')
    duration, = struct.unpack_from('<d',record,24)
    version, height, evm = struct.unpack('<QQQ',prefix)
    obj = dict(hardfork_version=version, height=height, evm_block_num=evm, block_time=block[0],
               begin_block_wall_time=start[0], apply_duration=duration)
    return metrics, obj, trace


def check(actual, expected):
    left, right = actual.split('\t')
    obj = json.loads(right)
    require(json.loads(left) == expected[0], 'observer bits')
    require(list(obj or {}) == list(expected[1] or {}), 'timing field order')
    require(obj == expected[1], 'record value')
    if obj:
        require(struct.pack('<d',obj['apply_duration']) == struct.pack('<d',expected[1]['apply_duration']),
                'duration rounding')
