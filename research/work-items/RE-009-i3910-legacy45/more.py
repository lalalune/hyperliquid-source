#!/usr/bin/env python3
"""Generate additional *inputs* only. Run with the legacy44 directory on PYTHONPATH."""
from fixtures import (SEED, OTHER, PREFIX, frame, block, compressed, huffman,
                      entropy_dict, entropy_sequence, literals, varint)


def stream(parts):
    """Pack reverse bitstream fields in the order in which they will be read."""
    word = 1
    for value, width in parts:
        assert 0 <= value < 1 << width
        word = word << width | value
    return word.to_bytes((word.bit_length() + 7) // 8, 'little')


def normalized(weights, log):
    """Encode a normalized-count header, with optional runs of absent symbols."""
    word, bits = log - 5, 4
    left, i = 1 << log, 0
    while left:
        count = weights[i]
        i += 1
        width = (left + 1).bit_length() - 1
        threshold = (2 << width) - left - 2
        value = count + 1
        encoded = value if value < (1 << width) else value + threshold
        word += encoded << bits
        bits += width + (value >= threshold)
        left -= abs(count)
        if not count:
            j = i
            while weights[i] == 0:
                i += 1
            for value in [3] * ((i-j)//3) + [(i-j) % 3]:
                word += value << bits
                bits += 2
    assert len(weights) == i
    return word.to_bytes((bits + 7) // 8, 'little')


def encode(symbols, freq, log):
    """Backtrack an FSE coding path from terminal state zero for exact symbols."""
    n = 1 << log
    assert sum(map(abs, freq)) == n
    low_prob = [i for i, w in enumerate(freq) if w == -1]
    rows = [None] * (n - len(low_prob)) + low_prob[::-1]
    order = (i * ((n >> 1) + (n >> 3) + 3) % n for i in range(n))
    free = (i for i in order if rows[i] is None)
    for i, w in enumerate(freq):
        for _ in range(w):
            rows[next(free)] = i
    options = [[] for _ in freq]
    for i, value in enumerate(rows):
        options[value].append(i)
    chunks = []
    state = 0
    for value in symbols[::-1]:
        positions = options[value]
        # The emitted low bits leave a rank in [frequency, 2*frequency).
        rank = state + n
        bits = 0
        while rank >= 2*len(positions):
            rank >>= 1
            bits += 1
        chunks.append((state % (1 << bits), bits))
        state = positions[rank-len(positions)]
    return [(state, log)] + chunks[::-1]


def fse_weights(v):
    """Seven explicit ones, one inferred. Two states, alternately four and three symbols."""
    freq = [16, 16]
    a = encode([1]*4, freq, 5)
    b = encode([1]*3, freq, 5)
    parts = [pair[i] for pair in zip(a, b) for i in (0, 1)] + [a[-1]]
    if v >= 6:
        parts = parts[:-2]
    data = normalized(freq, 5) + stream(parts)
    return bytes([len(data)]) + data


def huf(v, style, single=False):
    if style == 'fse':
        head = fse_weights(v)
        parts = [[((i+k) % 8, 3) for i in range(16)] for k in range(4)]
    elif style == 'depth12':
        head = bytes.fromhex('8b1123456789ab')
        parts = [[(1, 1)]*14 + [(k % 2, 12), (1-k % 2, 12)] for k in range(4)]
    elif style == 'tail':
        head = b'\xf2'
        counts = [19,16,16,16] if v == 1 else [17,17,17,16]
        parts = [[((i+k)%2,1) for i in range(n)] for k,n in enumerate(counts)]
    else:
        raise ValueError(style)
    n = sum(map(len,parts))
    lanes = list(map(stream,parts))
    if single:
        assert v >= 5
        data = head + stream(sum(parts, []))
    else:
        data = head + b''.join(len(s).to_bytes(2,'little') for s in lanes[:3]) + b''.join(lanes)
    if v == 1:
        encoded = block(0,n.to_bytes(2,'big') + data)
    elif v <= 4:
        encoded = ((len(data)<<21) + (n<<2)).to_bytes(5,'little') + data
    else:
        encoded = ((single<<20) + (n<<10) + len(data)).to_bytes(3,'big') + data
    return block(0,encoded + (bytes.fromhex('0000a80000000001') if v <= 4 else b'\0'))


def predefined(index):
    if index == 0:
        return 6, [4,3] + [2]*11 + [1]*3 + [2]*9 + [3,2] + [1]*5 + [-1]*4
    if index == 1:
        return 5, [1]*6 + [2]*3 + [1]*15 + [-1]*5
    return 6, [1,4,3] + [2]*6 + [1]*37 + [-1]*7


def varied(v, mode, repeat=False):
    """Three nonidentical LL/OF/ML triples and a final literal-only suffix."""
    lines = [(8,8,16),(4,3,12),(8,8,16)]
    if repeat:
        # Offsets 0, -1 and -2 request prior distances. Start with two
        # actual matches to initialize all orderings without a zero distance.
        lines = [(8,8,16),(4,3,12),(4,0,12),(0,0,16)]
        if v>=6:
            lines += [(0,-1,16),(4,-1,12),(0,-2,12)]
    columns = list(zip(*lines))
    def encoded(dist):
        if dist<=0:
            return (1-dist if v>=6 else 1), int(dist<0)
        value = dist+(3 if v>=6 else 0)
        return value,value.bit_length()-1
    codes = [columns[0], [encoded(d)[1]+int(v<=5 and d>0) for d in columns[1]],
             [n-(4 if v<=5 else 3) for n in columns[2]]]
    if mode == 'raw':
        tag = int(v <= 4)
    else:
        tag = 0 if v<=4 else 3
    flags = tag * 0x54
    tables, cols = b'', []
    for j, col in enumerate(codes):
        if mode == 'raw' and v <= 5:
            cols.append([(x,(6,5,7)[j]) for x in list(col) + [0]])
        elif mode == 'raw':
            log, freq = predefined(j)
            cols.append(encode(col, freq, log))
        else:
            log = 5 if mode == 'small' else (10 if v<=5 else 9) - int(j==1)
            freq = [0]*(1+max(col))
            freq[min(col)] = -1 if mode == 'minus' else 1 << (log-1)
            freq[max(col)] = (1<<log) - abs(freq[min(col)])
            cols.append(encode(col, freq, log))
            tables += normalized(freq, log)
    parts = [col[0] for col in cols]
    for i, (_,dist,_) in enumerate(lines):
        value,width = encoded(dist)
        tail = (value-(1<<width), width)
        if v<=4:
            parts.extend([cols[0][i+1],cols[1][i+1],tail,cols[2][i+1]])
        else:
            parts.append(tail)
            if i+1<len(lines):
                order = (1,0,2) if v==5 else (0,2,1)
                parts += [cols[k][i+1] for k in order]
    count = len(lines).to_bytes(2 if v<=4 else 1, 'little')
    header = count + bytes([flags]) + (b'\0' if v<=5 else b'')
    return block(0,literals(v, SEED + OTHER + PREFIX) + header + tables + stream(parts))


def plain(v, data, width=2):
    n = len(data)
    if v == 1:
        return block(1,data)
    if v<=4:
        return ((n<<2)+1).to_bytes(3,'little') + data
    assert n < 4096
    return (((8+width) << (8*width-4)) + n).to_bytes(width,'big') + data


def long_match(v, style):
    if v<=5:
        n, m = (80,164) if style==0 else (330,450)
        def count(value,base):
            if value<base+255:
                return bytes([value-base])
            if v<=4:
                return b'\xff'+value.to_bytes(3,'little')
            return b'\xff'+((value<<1)+(style==2)).to_bytes(2+(style==2),'little')
        ext = count(n,63)+count(m-4,127)
        seq = (b'\x01\0\xa8' if v<=4 else b'\x01\x54')+bytes([len(ext)])+ext
        seq += bytes([63,4,127]) + stream([(0,3)])
    else:
        n,m = 67,137
        # LL code 25 has base 64 and 6 extra bits. ML code 43 has base 131 and 7 bits.
        seq = bytes([1,0x54,25,3,43]) + stream([(3,3),(6,7),(3,6)])
    data = (SEED*42)[:n]
    return block(0, plain(v,data,2+int(style==2)) + seq), n+m


def many(v,count):
    head = count.to_bytes(2,'little') if v<=4 else (count + 32768).to_bytes(2,'big')
    head += b'\xa8' if v<=4 else b'\x54'
    if v<=5:
        head += b'\0'
    # A 1-byte distance and a match of eight bytes. Only later formats
    # need two transmitted offset bits per sequence.
    codes = bytes([0,1,4]) if v<=5 else bytes([0,2,5])
    trailer = stream([(0,0 if v<=5 else 2)]*count)
    return frame(v,block(1,SEED),block(0,literals(v,b'')+head+codes+trailer))


def more():
    for v in range(1,8):
        def row(name,src,n,d=b''):
            return v,name,(varint(n)+src).hex(),d.hex() or '-',n
        yield row('varied-repeat',frame(v,varied(v,'raw',True)),120)
        yield row('many',many(v,129),1040)
        yield row('many-short',many(v,129),1039)
        for kind in [0,1]:
            zero = block(kind,b'')
            yield row('zero-'+str(kind),frame(v,zero,block(1,SEED)),8)
            yield row('zero-end-'+str(kind),frame(v,block(1,SEED),end=zero),8)
        for mode in ('raw','small','large','minus'):
            src = frame(v,varied(v,mode))
            yield row('varied-'+mode,src,68)
            yield row('varied-'+mode+'-short',src,67)
        for style in ('fse','depth12','tail'):
            n = 67 if style=='tail' else 64
            yield row('weights-'+style,frame(v,huf(v,style)),n)
            if v>=5:
                yield row('single-'+style,frame(v,huf(v,style,True)),n)
        for style in range(3 if v==5 else 2 if v<=4 else 1):
            data,cap = long_match(v,style)
            yield row('long-lengths-'+str(style),frame(v,data),cap)
            yield row('long-lengths-short-'+str(style),frame(v,data),cap-1)
        for n in (12,15,16):
            yield row('short-match-'+str(n),frame(v,compressed(v,ml=4)),n)
        if v>=5:
            training = entropy_dict(v)
            malformed = training[:8 if v==7 else 4]+bytes(12)+SEED
            yield row('dict-bad-raw',frame(v,block(1,SEED)),8,malformed)
            yield row('dict-bad-self',frame(v,compressed(v)),24,malformed)
            for sep, pad in [('adjacent',b''), ('raw',block(1,SEED))]:
                entropy = entropy_sequence(v,True)
                yield row('tables-twice-'+sep,frame(v,entropy,pad,entropy),40,training)
                repeat = huffman(v,True,True)
                yield row('huffman-twice-'+sep,frame(v,repeat,pad,repeat),136,training)
            for width in (2,3):
                yield row('plain-header-'+str(width),frame(v,block(0,plain(v,SEED,width)+b'\0')),8)
        if v>=6:
            raw = block(1,SEED*33)
            for width in ((2,8) if v==6 else (2,4,8)):
                flags = (128 if width==2 else 192) if v==6 else {2:64,4:128,8:192}[width]
                hdr = bytes([flags])+bytes(v-6)+(8 if width==2 else 264).to_bytes(width,'little')
                yield row('size-width-'+str(width),frame(v,raw,header=hdr),264)
            hdr = bytes([16])+bytes(v-6)
            yield row('unused',frame(v,raw,header=hdr),264)
        if v==7:
            yield row('reps-partial',frame(v,compressed(v,dist=None)),24,
                      entropy_dict(v,reps=(2,0,4)))
            yield row('reps-partial-missing',frame(v,compressed(v,b'',ll=0)),16,
                      entropy_dict(v,reps=(2,0,4)))
            yield row('id-mismatch-malformed',frame(v,block(1,SEED),header=b'\x01\0\x0a'),8,malformed)
            for window in (135,136,137,255):
                yield row('window-'+str(window),frame(v,block(1,SEED),header=bytes([0,window])),8)
            for flags,width in [(33,1),(34,2),(35,4)]:
                hdr=bytes([flags]) + (9).to_bytes(width,'little') + b'\x08'
                yield row('id-direct-'+str(width),frame(v,block(1,SEED),header=hdr),8,training)
                yield row('bad-id-direct-'+str(width),frame(v,block(1,SEED),header=hdr),8,malformed)


if __name__=='__main__':
    for fields in more():
        print(*fields)
