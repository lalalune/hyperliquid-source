"""Bind the 1.52.3 reporter polls to all original serialization and writer comparisons."""
import json
from pathlib import Path

from verify import require, sha


def verify(prior, result, raw, write):
    report = json.loads(json.dumps(result, sort_keys=True))
    old = json.loads((prior/'records.json').read_text())
    data = bytes.fromhex(raw)
    original = bytes.fromhex((prior/'rebuilt.hex').read_text())
    updated = dict(target_sha256=report['target_sha256'], polls=[],
                   writer_edges=report['source_edges'][:3])
    for new, before in zip(updated['writer_edges'], old['source_edges'][:3], strict=True):
        for key in ('source_sha256', 'offset'):
            before[key] = new[key]
    output = Path(__file__).resolve().parent/'writers.json'
    direct = 'RegistryKey$GT$9serialize' in report['records'][-1]['symbol']
    if direct:
        # The same six serializers and both boxed polls must survive the change.
        updated = dict(target_sha256=report['target_sha256'], polls=[],
                       edges=report['source_edges'])
        old['source_edges'] = updated['edges']
    for current, saved in zip(report['records'], old['records'], strict=True):
        pos = current['source_offset']
        body = data[pos:pos+current['source_size']]
        require(sha(body) == current['source_body_sha256'], 'complete source')
        if saved['start'] in (0x4781880, 0x4784e90):
            updated['polls'].append(dict(start=saved['start'], body=body.hex(),
                                         relocations=current['relocations']))
            for key in ('source_size', 'source_body_sha256', 'relocations'):
                saved[key] = current[key]
        elif direct and saved['start'] == 0x4781f10:
            updated['endpoint'] = dict(body=body.hex(), symbol=current['symbol'],
                                       relocations=current['relocations'])
            for key in ('symbol', 'source_size', 'source_body_sha256', 'relocations'):
                saved[key] = current[key]
        else:
            offset = saved['source_offset']
            require(body == original[offset:offset+saved['source_size']], 'unchanged serializer')
        saved['source_offset'] = pos
    require(old == report, 'native evidence, serialization code or writer edges changed')
    if direct:
        require(updated.pop('polls') == json.loads(output.read_text())['polls'], 'boxed polls')
        output = prior.parent/'RE-012-node115-report-endpoints/writers.json'
    text = json.dumps(updated, indent=2, sort_keys=True)+'\n'
    if write:
        output.write_text(text)
    else:
        require(output.read_text() == text, 'changed reporter input')
