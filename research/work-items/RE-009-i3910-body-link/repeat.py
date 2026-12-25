"""Check the joint run made before collecting the linker optimization remarks."""
import gzip
import re
import sys
from pathlib import Path

from capture_lld import c, require, sha
from logs_lld import map_excerpt, save_gzip
from verify_lld import verify_map


def export(root, path):
    p = path/'repeat'
    p.mkdir(exist_ok=True)
    raw = (root/'evidence/links.json').read_bytes()
    save_gzip(p/'links.json.gz',raw)
    data = c.read(root/'evidence','links')['joint']
    for name, digest in data['logs'].items():
        full = (root/'joint'/name).read_bytes()
        require(sha(full) == digest, 'first run input')
        if name == 'link.map':
            full = map_excerpt(full.decode(),data['links']).encode()
        save_gzip(p/(name+'.gz'),full)


def verify(path):
    import json
    def read(name):
        return gzip.decompress((path/'repeat'/(name+'.gz')).read_bytes())
    first = json.loads(read('links.json'))['joint']
    current = c.read(path,'links')['joint']
    require(first['rows'] == current['rows'] == c.read(path,'records'), 'different rows')
    require(first['objects'] == current['objects'], 'cache inventory')
    require(b'--opt-remarks' not in read('application.cmd'), 'first run collected remarks')
    for name,digest in first['logs'].items():
        if name != 'link.map':
            require(sha(read(name)) == digest, 'compiler inputs')
    for earlier, later in zip(first['links'],current['links'],strict=True):
        verify_map(read('link.map').decode().splitlines(),earlier)
        # Only the Cargo executable hash prefix differs in map labels.
        def suffix(item):
            return re.sub('^archive_scan-[0-9a-f]{16}[.]lto[.]','',item['map_member'])
        require(suffix(earlier) == suffix(later), 'map member')
        require(earlier == dict(later,map_member=earlier['map_member']), 'changed link')
    print('same executable',first['links'][0]['image_sha256'])
    print('same',len(first['objects']),'cached ET_REL hashes, linked fields, raw frames and compiler rows')
    print('first map',first['logs']['link.map'])
    print('remarks map',current['logs']['link.map'])


if __name__ == '__main__':
    if len(sys.argv) == 3:
        export(Path(sys.argv[1]),Path(sys.argv[2]))
    verify(Path(sys.argv[-1]) if len(sys.argv) == 3 else Path(__file__).resolve().parent)

