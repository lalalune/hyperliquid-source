"""Extract compiler-only ET_REL sections, symbols, RELA and frame metadata."""
from hashlib import sha256
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
SYMBOLS = {
    'alloc': {
        'format': '3fmt6format12format_inner',
        'error': '5ErrorNtB5_5Debug3fmt',
        'writer': '3fmt5Write9write_str',
        'character': '3fmt5Write10write_char',
        'write_fmt': '3fmt5Write9write_fmt',
        'string_drop': '13drop_in_placeNtNtCslNYArtu3iFV_5alloc6string6String',
        'raw_error': '7raw_vec12handle_error',
        'overflow': '7raw_vec17capacity_overflow',
        'lossy': '6String15from_utf8_lossy',
        'grow': '11RawVecInner11finish_grow',
        'cstring': '7CString19__from_vec_unchecked',
    }, 'core': {
        'display': '3fmtReNtB6_7Display3fmtB8_',
        'pad': '9Formatter3pad',
        'write': '3fmt5write',
        'unwrap': '6result13unwrap_failed',
    },
}


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=1) + '\n').encode()


def unwind(frame):
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in frame.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


def extract(path):
    import unwind_compare_115 as u
    from unwind_compare_115 import require

    def function(obj, token):
        (syms, idx, offset, n), = [r for r in obj.functions() if any(token in s for s in r[0])]
        symbol, = syms
        raw = obj.section(idx)
        require(offset == 0 and n == len(raw), 'whole compiler STT_FUNC')
        fields = []
        for k, (kind, ref, add) in sorted(obj.relocations(idx).items()):
            name = obj.section_name(obj.syms[ref][2]) if kind == 2 else obj.symbol(ref)
            require(kind in (2, 4, 9) and add == -4 and raw[k:k+4] == bytes(4), 'ELF fixup')
            fields.append([k, kind, add, name])
        return dict(section=idx, symbol=symbol, raw=raw.hex(), fields=fields,
                    unwind=unwind(obj.frame(idx, 0)))

    def data_sections(obj):
        result = {}
        for k, sh in enumerate(obj.sh):
            label = obj.section_name(k)
            if not label.startswith(('.data.rel.ro..Lanon.', '.rodata..Lanon.')):
                continue
            raw = obj.section(k)
            refs = []
            for off, (kind, ref, add) in sorted(obj.relocations(k).items()):
                require(kind == 1 and raw[off:off+8] == bytes(8), 'absolute data field')
                _, _, idx, start, _ = obj.syms[ref]
                if obj.section_name(idx).startswith('.text.'):
                    require(start + add == 0, 'method entry')
                    refs.append([off, 'fn', obj.symbol(ref)])
                else:
                    require(obj.section_name(idx) == '.rodata.str1.1', 'source path section')
                    path = obj.section(idx)[start+add:].split(b'\0')[0]
                    refs.append([off, 'path', path.decode()])
            result[label] = dict(section=k, alignment=sh[8], flags=sh[2], raw=raw.hex(), fields=refs)
        return result

    rows, objects, control = {}, {}, {}
    for lib, labels in SYMBOLS.items():
        obj = u.Object((path / (lib+'.o')).read_bytes())
        objects[lib] = sha(obj.data)
        for key, token in labels.items():
            rows[key] = function(obj, token)
            rows[key]['crate'] = lib
        if lib == 'alloc':
            constants = data_sections(obj)
        obj = u.Object((path / ('system-'+lib+'.o')).read_bytes())
        objects['system-'+lib] = sha(obj.data)
        key = 'format' if lib == 'alloc' else 'display'
        control[key] = function(obj, labels[key])
    return dict(toolchain='1.95.0-x86_64-unknown-linux-gnu',
                inputs={f: sha((HERE/f).read_bytes()) for f in ('probe.rs', 'Cargo.lock', 'Cargo.toml')},
                objects=objects, functions=rows, constants=constants, system=control)
