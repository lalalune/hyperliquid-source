"""Link the #115 register-form pretty JSON writer to the previously recovered token writer."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-i3912-validator-vote-json'))
import json_writers as writers
from json_writers import v

WRITER = 0x46d1dd0
TOKEN = 0x469a670
CHILD = HERE.parent / 'RE-005-node115-unvalidated-token-content'
CHILD_SHA = 'ba40afd14ec4a7e2980d5e048d419addb1bddd3d299237910f3e86a326333f5c'


def token_call(raw):
    assert raw[1408] == 0xe8 and v.field(raw, WRITER, 1409) == TOKEN


def check_token(node, slots, writer):
    raw = v.body(node, WRITER)
    token_call(raw)
    helper = writer['helpers'][hex(TOKEN)]
    assert helper['status'] == 'fixed-and-frame' and helper['sites'] == [1409]
    assert 'Unvalidated<T>' in helper['role']
    assert sum(q['status'] == 'fixed-and-frame' for q in writer['helpers'].values()) == 24
    row, = [r for r in writer['relocations'] if r['offset'] == 1409]
    assert row['kind'] == 4 and row['symbol'] == writer['helpers'][hex(TOKEN)]['symbol']
    data = (CHILD / 'records.json').read_bytes()
    assert v.digest(data) == CHILD_SHA
    packet = json.loads(data)
    assert packet['target_sha256'] == v.SHA
    rec, = [r for r in packet['records'] if r['start'] == TOKEN]
    target = v.body(node, TOKEN)
    off = rec['source_offset']
    source = (CHILD / 'bodies.bin').read_bytes()[off:off+len(target)]
    assert rec['end'] == TOKEN + len(target) == 0x469a76d
    assert v.digest(target) == rec['target_body_sha256'] == writer['target']['targets'][hex(TOKEN)]['sha256']
    assert v.digest(source) == rec['source_body_sha256']
    assert bytes.fromhex(helper['body']) == source
    assert [(r['offset'], r['kind'], r['width'], r['addend']) for r in helper['relocations']] == [
        (r['offset'], r['type'], r['width'], r['addend']) for r in rec['relocations']]
    result = v.compare(source, target, rec['relocations'])
    assert all(rec[k] == value for k, value in result.items())
    assert result['relocation_qualified'] and result['non_relocation_bytes'] == 209
    edges, _, _ = v.refs(target, TOKEN)
    assert len(edges) == len(rec['relocations']) == 11
    links = []
    for field, item in zip(rec['relocations'], rec['destinations'], strict=True):
        k = field['offset']
        kind, dest = edges[k]
        assert k == item['offset'] and kind == field['type'] and hex(dest) == item['target']
        if kind == 2:
            word = {73: b'Token', 145: b'Unvalidated'}[k]
            assert v.ro(node, dest, len(word)) == word
            links.append(word.decode())
        else:
            fn = slots[dest] if kind == 9 else dest
            assert hex(fn) in writer['helpers']
            if fn == 0x63f0a50:
                assert v.plt(node, fn) == '_Unwind_Resume'
            links.append(hex(fn))
    changed = bytearray(raw)
    changed[1409] ^= 1
    v.expect_failure(lambda: token_call(changed))
    assert v.compare((HERE / 'bodies.bin').read_bytes(), changed, writer['relocations'])['relocation_qualified']
    print('Token call +0x580 targets 0x469a670. Independent helper 253 B, 209/209 fixed. '
          'Rejected a redirected call despite unchanged fixed bytes.')
    print('Token helper referents', ' '.join(links))
    return links


def check_link(binary, links):
    image = v.Image(binary.read_bytes())
    slots = v.relative(image)
    root, = [pc for pc, name in image.names.items() if 'ValidatorL1VoteAction' in name and
             '9serialize' in name and pc in image.fdes and len(v.body(image, pc)) == 5480]
    token = v.field(v.body(image, root), root, 1409)
    edges, _, _ = v.refs(v.body(image, token), token)
    for (k, (kind, address)), target in zip(edges.items(), links, strict=True):
        if kind == 2:
            assert target in ('Token', 'Unvalidated')
            assert v.ro(image, address, len(target)) == target.encode()
        elif target == '0x63f0a50':
            assert v.plt(image, address) == '_Unwind_Resume'
        else:
            # Linker aliases and duplicate drop glue can appear under the
            # same name. Check the resolved definition at this exact site.
            dest = slots[address] if kind == 9 else address
            name = writers.label(image.names[dest])
            if target == '0x46ecd10':
                assert 'drop_in_place' in name and 'content::Content' in name
            elif target == '0x6355830':
                assert name == '_rjem_malloc'
            elif target == '0x141e251':
                assert name.endswith('::handle_alloc_error')
            else:
                assert target == '0x1680cab' and name.endswith('::panic_in_cleanup')
    print('All 11 token fields resolve in the same link as the writer.')


if __name__ == '__main__':
    writers.HERE = HERE
    writers.main()
    node = v.Image(v.TARGET.read_bytes(), v.TARGET_NAMES)
    writer, = json.loads((HERE / 'records.json').read_bytes())['records']
    assert writer['start'] == WRITER
    links = check_token(node, v.relative(node), writer)
    if '--link' in sys.argv:
        check_link(Path(sys.argv[sys.argv.index('--link')+2]), links)
