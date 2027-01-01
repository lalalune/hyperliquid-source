"""Test both #115 sibling SizeWriter implementations, without placing operands."""
import hashlib
import json
import struct
import sys
from pathlib import Path

from scan import HERE, Image, TARGET, SHA, load_fdes

sys.path.insert(0,str(HERE.parent/'RE-005-node115-serialization-size-frontier-wave1'))
import rebuild


def probe():
    img = Image(TARGET.read_bytes())
    ends = dict(load_fdes(img.data))
    def code(a):
        off = img.offset(a)
        return img.data[off:off+ends[a]-a]
    def call(pc):
        off = img.offset(pc)
        assert img.data[off]==0xe8
        return pc+5+struct.unpack_from('<i',img.data,off+1)[0]
    a,b = 0x24e8860,0x24e82a0
    assert call(0x27027d1)==a and call(0x24e888c)==0x29360e0
    assert call(0x24e89bb)==call(0x24e89d7)==0x2788050
    assert img.relative[0x64df520]==0x1681da0
    assert img.locations()[0x643b688]=='z_forks/bincode-fork/src/enc/write.rs'
    assert struct.unpack_from('<II',img.data,img.offset(0x643b688)+16)==(78,9)
    assert (len(code(a)),len(code(b)))==(536,530)
    rows = []
    for units in [3,1,2,4,5,8,16]:
        build = rebuild.build('encoders',units)
        for key in ('neg_deque_plain','deque_peek'):
            if key not in build:
                rows.append([units,key,'no symbol'])
                continue
            fn = build[key]
            body = fn['body']
            assert len(body)!=len(code(a))
            if units==3 and key=='deque_peek':
                assert rebuild.compare(body,code(b),rebuild.fields(fn))['relocation_qualified']
            rows.append([units,key,len(body),hashlib.sha256(body).hexdigest()])
    return dict(sha256=SHA,target=hex(a),extent=len(code(a)),target_sha256=hashlib.sha256(code(a)).hexdigest(),
                positive_control=hex(b),builds=rows)


if __name__=='__main__':
    result = probe()
    path = HERE/'deque.json'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
    else:
        assert result==json.loads(path.read_bytes())
    print('0x24e8860: 536 bytes, no equal extent. 0x24e82a0: 530 bytes, CGU3 positive control passed')
