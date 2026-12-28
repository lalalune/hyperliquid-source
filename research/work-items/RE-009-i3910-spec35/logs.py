"""Keep complete compiler diagnostics, both rustc commands and the relevant lld input lines."""
from pathlib import Path
import gzip
import sys
import struct
import json

from collect import c


def addresses(packet):
    scan, pair, projection = packet['links']
    live = {int(link['start'], 16) for link in (scan, pair, projection)}
    live.update(int(detail['to'], 16) for detail in pair['fields'] if detail['offset'] in (0x2b, 0x233))
    live.update(int(reader['start'], 16) for reader in packet['readers'].values())
    return live


def tail(folder, record):
    """Keep the unmodified final FDE and its actual PC-relative section relocation."""
    obj = c.refs.uc.Object((folder / record['member']).read_bytes())
    sec, pos = list(obj.frame_places())[-1]
    c.require(obj.section_name(sec) == record['section'], 'last object FDE')
    frame, = [i for i in range(len(obj.sh)) if obj.section_name(i) == '.eh_frame']
    data = obj.section(frame)
    off, = [a for a, site in obj.relocations(frame).items()
            if site[0] == 2 and obj.place(site) == (sec, pos)]
    start = off - 8
    c.require(start + 4 + struct.unpack_from('<I', data, start)[0] == len(data), 'trailing FDE')
    return dict(member=record['member'], section=record['section'], alignment=obj.sh[frame][8],
                start=start, end=len(data), next_pc=off, raw=data[start:].hex())


def main():
    out = Path(sys.argv[1])
    dest = out/'evidence'
    log_folder = dest/'logs'
    log_folder.mkdir(exist_ok=True)
    for key, data in c.read(dest, 'links').items():
        case = out/key
        frame = tail(case, data['links'][2]['et_rel'])
        (log_folder/(key+'.fde.json')).write_text(json.dumps(frame)+'\n', encoding="utf-8")
        for name, digest in data['logs'].items():
            raw = (case / name).read_bytes()
            c.require(c.sha(raw) == digest, 'changed log')
            save = log_folder/(key+'.'+name)
            if name == 'link.map':
                unpadded = {format(va, 'x').encode() for va in addresses(data)}
                lines = [line for line in raw.splitlines(True) if line.split(None, 1)[:1]
                         and line.split(None, 1)[0] in unpadded]
                c.require({line.split(None, 1)[0] for line in lines} == unpadded, 'map inputs')
                save.write_bytes(b''.join(lines))
                print(key, 'map', digest, len(lines), 'raw lines for', len(unpadded), 'addresses')
            elif name == 'compiler.log':
                save.with_suffix('.log.gz').write_bytes(gzip.compress(raw, mtime=0))
            else:
                save.write_bytes(raw)


if __name__ == '__main__':
    main()
