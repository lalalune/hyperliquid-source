"""Replay the read and compare both output files and the shared counter."""
import struct
import tempfile
import subprocess
from datetime import datetime, timedelta
from runner import Reader, fields, require, x
from check_files import cases, timestamp
from byte_progress import digest

START = (525600, 0)
MAX = (1<<64)-1


def samples():
    # Exercise both division widths, the starting minute, backward jumps,
    # distant dates, a positive leap second and the pre-epoch clamp.
    dates = [(text, struct.pack('<iII', word, 0, 0))
             for text, word in [('-0001-01-01T00:00:00',-8192+16+11), ('0000-01-01T00:00:00',20)]]
    dates.extend(timestamp(datetime(y,m,d,h,mi,s),ns) for y,m,d,h,mi,s,ns in [
        (1,1,1,0,0,0,0), (1969,12,31,23,59,59,999999999), (1970,1,1,0,0,0,0),
        (1970,2,19,17,2,47,295000000), (1970,2,19,17,2,47,296000000),
        (1971,1,1,0,0,0,0), (1971,1,1,0,0,59,999999999),
        (1971,1,1,0,1,0,0), (1971,1,1,0,1,0,1), (1970,1,1,0,0,0,1),
        (2000,2,29,23,59,59,999999999), (2016,12,31,23,59,59,999999999),
        (2016,12,31,23,59,59,1000000000), (2016,12,31,23,59,59,1999999999),
        (2017,1,1,0,0,0,0),
    ])
    for i,(text,case) in enumerate(cases()):
        if i < len(dates):
            tick = dates[i]
        elif i >= 188:
            tick = timestamp(datetime(9999,12,31,23,59,59),999999999)
        else:
            tick = timestamp(datetime(2024,2,29)+timedelta(seconds=60*(i//3)+(0,-1,-61)[i%3]), i)
        yield text, case, tick


def examples(reader):
    rows = []
    before = START
    for i,(text,case,(stamp,clock)) in enumerate(samples()):
        raw, _, _ = case
        desc = text.split()
        args = [part.hex() for part in fields(raw)] + [desc[-2],stamp,desc[-1]]
        inp = (case,False,clock,before)
        expected = reader.sample(*inp)
        require(reader.sample(case,True,clock,before) == expected, 'different tracking result')
        after, events, state, pretty, line = expected
        due = after[0] > before[0]
        order = ['daily','hourly','read','wall','minute'] + (['reset'] if due else [])
        require(events == order+['prepare','move','clock','append',[5,0],'repeat'], 'order')
        require(after[0] >= before[0] and after[1] == (1 if due else min(MAX,before[1]+1)),
                'count transition')
        rows.append(dict(args=' '.join(args),inp=inp,expected=expected))
        before = after
    return rows


def controls(im, rows):
    # Include a field change on each of the two lock paths for every engine source.
    changes = {
        0x4fc47d0:(6,7),
        0x4fc48b4:(16,24), 0x4fc48c0:(40,48), 0x4fc48c5:(232,240),
        0x4fc48d4:(104,108), 0x4fc48dc:(96,108), 0x4fc48f6:(78,228),
        0x4fc4a11:(16,24), 0x4fc4a1d:(40,48), 0x4fc4a22:(232,240),
        0x4fc4a31:(104,108), 0x4fc4a39:(96,108), 0x4fc4a53:(78,228),
        0x564851a:(79,76), 0x564851f:(88,96),
        0x564853b:(119,118), 0x564856b:(31,30), 0x564859a:(104,96),
        0x56488a8:(69,68), 0x56488e8:(48,32),
    }
    result = {}
    for pc,(old,new) in changes.items():
        require(im.blob[im.offset(pc)] == old, f'control byte {pc:#x}')
        reader = Reader(im,{pc:new})
        for i,row in enumerate(rows):
            case, _, clock, before = row['inp']
            reason = 'different result'
            try:
                track = 0x4fc4a07 <= pc < 0x4fc4a6e
                if reader.sample(case,track,clock,before) == row['expected']:
                    continue
            except (ValueError,x.Halt) as exc:
                reason = str(exc)
            result[hex(pc)] = dict(old=old,new=new,first_case=i,reason=reason)
            break
        require(hex(pc) in result, f'undetected mutation {pc:#x}')
    return result


def compare(im, executables):
    reader = Reader(im)
    rows = examples(reader)
    data = ('\n'.join(r['args'] for r in rows)+'\n').encode()
    out = bytearray()
    tsv = ['input\tminute\tcount\tstate_hex\tpretty_hex\tcompact_hex']
    for row in rows:
        (minute,count),events,state,snap,log = row['expected']
        out += struct.pack('<2Q',minute,count)
        for raw in (snap,log):
            out += struct.pack('<I',len(raw))+raw
        tsv.append('\t'.join([row['args'],str(minute),str(count),state.hex(),snap.hex(),log.hex()]))
    for exe in executables:
        for flag in ('plain','track'):
            with tempfile.TemporaryDirectory(dir=exe.parent) as home:
                actual = subprocess.check_output([exe,home,flag],input=data)
                if out != actual:
                    n = next((i for i,(a,b) in enumerate(zip(out,actual)) if a != b),
                             min(len(out),len(actual)))
                    raise ValueError(f'output mismatch at {n} ({exe} {flag})')
    before = (MAX,MAX)
    case, _, clock, _ = rows[0]['inp']
    for tracking in (False,True):
        after,events,_,_,_ = reader.sample(case,tracking,clock,before)
        require(after == before and 'reset' not in events, 'counter saturation')
    mutations = controls(im,rows)
    # With inactive TLS both executor routes converge. Retain the negative
    # result and distinguish only the path taken, never the state bytes.
    bypass = Reader(im,{0x5648443:0})
    require(im.blob[im.offset(0x5648443)] == 1, "executor selector")
    for row in rows:
        require(bypass.sample(*row["inp"]) == row["expected"], "idle TLS equivalence")
    require(0x4e4709f in reader.seen and 0x4e4709f not in bypass.seen
            and 0x4e47104 in bypass.seen and 0x4e47104 not in reader.seen, "preflight paths")
    result = dict(cases=len(rows), preflight_bypass_equal=len(rows), tracking_modes=2, steps=reader.steps, sites=len(reader.seen),
                  resets=sum('reset' in r['expected'][1] for r in rows), mutations=len(mutations),
                  input_sha256=digest(data), output_sha256=digest(out), output_bytes=len(out))
    return result, mutations, '\n'.join(tsv)+'\n', reader
