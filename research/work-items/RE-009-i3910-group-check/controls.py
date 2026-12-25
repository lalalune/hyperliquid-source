"""Whitespace-only source controls for a private extraction of the pinned git object."""
from pathlib import Path
import sys, tarfile, hashlib

H = Path('research/work-items/RE-009-i3910-storage-checkpoint-group/harness')
controls = {
    'db/src/db_hub.rs': ('7da7b71d6ecd60b7eeb40fd772a4cb2570b4aca6696f33e9353f1bf3d36fe092',43,58,(62,66,68)),
    'base/src/fu.rs': ('2389790c8352c42ca15afa516231f19e1500a406831aaf9d026a5daee9a7a175',122,253,(256,)),
}
mode = sys.argv[1]
consumer=mode.startswith('consumer')
direct=mode=='direct'
dispatch=mode=='dispatch'
if direct or dispatch: mode='exact'
mode=mode.removeprefix('consumer-')
assert mode in {'exact','unpadded','indented'}
with tarfile.open('probe.tgz') as archive:
    for file, (digest,first,last,calls) in controls.items():
        path=H/file
        raw=archive.extractfile(str(path)).read()
        assert hashlib.sha256(raw).hexdigest()==digest
        lines = raw.decode().splitlines(keepends=True)
        if mode=='unpadded':
            assert not any(x.strip() for x in lines[first-1:last])
            del lines[first:last]  # retain one blank line between functions
        if mode=='indented':
            for i in calls:
                lines[i-1]=' '+lines[i-1]
        changed=''.join(lines).encode()
        assert changed.split()==raw.split()
        path.write_bytes(changed)
    app=H/'app/src/main.rs'
    raw=archive.extractfile(str(app)).read()
    assert raw.endswith(b'}\n')
    if consumer:
        raw=raw[:-2]+b'    std::hint::black_box(RocksDbShard::mark_checkpoint_complete as fn(RocksDbShard, &str));\n}\n'
    if direct:
        raw=raw[:-2]+b'    let second = std::hint::black_box(RocksDbShard::Exchange);\n    second.mark_checkpoint_complete(std::hint::black_box(&p));\n}\n'
    if dispatch:
        raw=raw[:-2]+b'    let publish = std::hint::black_box(RocksDbShard::mark_checkpoint_complete as fn(RocksDbShard, &str));\n    publish(RocksDbShard::Exchange, &p);\n}\n'
    app.write_bytes(raw)
