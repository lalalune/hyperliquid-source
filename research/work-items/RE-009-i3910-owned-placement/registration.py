"""Independently locate the registry token and test both halves of its lifetime."""
import json
import struct

from compiler import REGISTRY, check
from locate import HERE, STARTS, only, read_body, template_matches

STRICT, RELEASE, GUARD = 0x1560e30, 0x1570bf0, 0x1569a40
REG = dict(zip((STRICT, RELEASE, GUARD), (n for _, _, n in REGISTRY), strict=True))

# These are roles of the RELAs emitted for the separate park probe.
TAGS = {
    '9lock_slow': 'lock', '11unlock_slow': 'unlock',
    'fmt6format12format_inner': 'format_inner', '12handle_error': 'raw_vec_error',
    '9panic_fmt': 'panic_fmt', '16panic_in_cleanup': 'panic_in_cleanup',
    '_rjem_malloc': '_rjem_malloc', '_rjem_sdallocx': '_rjem_sdallocx', 'memcpy': 'memcpy',
    'MutexGuard': 'guard', '6insert17h': 'insert', '6remove17h': 'remove',
    '_Unwind_Resume': 'resume', '$RF$T$u20$as$u20$core..fmt..Display': 'ref_string_display',
    '7Display3fmt': 'string_display',
}
DUPLICATE = b'\x1bSingleton already created: \xc0\0'
MISSING = b'\x19Singleton never created: \xc0\0'
SEP = b'\xc0\x02::\xc0\0'


def reg_role(index, r):
    s = r['symbol']
    if '5NAMES' in s:
        check(r['kind'] == 2 and r['nobits'] == 32 and r['value'] == 0, 'static registry')
        check(r['addend'] in (-4, 4), 'mutex/tree offset')
        return 'names'
    if 'bytes' in r:
        return {DUPLICATE: 'duplicate', MISSING: 'missing', SEP: 'separator'}[bytes.fromhex(r['bytes'])]
    if 'table' in r:
        check(len(bytes.fromhex(r['table'])) == 24 and r['entries'][0][0] == 0, 'panic location')
        return ('duplicate', 'missing')[index] + '_location'
    return only((v for k,v in TAGS.items() if k in s),s)


def select_guard(img):
    # Select the cleanup by its unique 15 fixed bytes before consulting
    # any other template. Hide it before all disjoint binding queries.
    src = json.loads((HERE/'registration-witnesses.json').read_text())['guard']
    check(src['fields'] == [[15,4]],'guard template')
    dest = only(template_matches(img,src),'guard')
    check(dest == GUARD,'guard start')
    img.hide(dest,REG[dest])
    return img.record('code.guard',dest,'unique fixed prefix, final field excluded',
                      source_id=src['id'])


def registry_code(img, code):
    sources = json.loads((HERE/'registration-witnesses.json').read_text())
    for key,src in sources.items():
        if key == 'guard':
            continue
        dest = only(template_matches(img,src),key)
        if key == 'lock':
            # The parking_lot witness is qualified by the paired TLSGD
            # relaxation documented in RE-012-node115-timed-acquire.
            check(read_body(src['source'],src['size'])[40:56] ==
                  bytes.fromhex('66488d3d00000000666648e800000000') and
                  img.read(dest+40,12) == bytes.fromhex('64488b042500000000488d80'),
                  'GD to LE relaxation')
        code[key] = img.record('code.'+key,dest,'unique disjoint compiler template',
                               source_id=src['id'])
    # Resolve the actual token calls without using either implementation,
    # the constructor, or the measured ArcInner drop.
    for key,site,addr in (('acquire', (0x38c6590,0x38c664d), STRICT),
                          ('release', (code['registration_drop'],code['registration_drop']+9), RELEASE)):
        slot = img.edge(*site)
        check(img.in_section(slot,'.got') and img.dynamic[slot] == addr, key)
        code[key] = img.record('code.'+key,addr,'disjoint indirect call and RELATIVE',
                               site=hex(site[1]),slot=hex(slot))
    release_slot = img.edge(code['registration_drop'],code['registration_drop']+9)
    for name,delta in (('registration_drop_sibling',9),('dir_arc_release',52)):
        check(img.edge(code[name],code[name]+delta) == release_slot,
              'separate registration release')
    retry = code['retry']
    for offset,label in ((0x6c,'ref_string_display'),(0xab,'insert'),(0x17e,'insert'),
                         (0x2c6,'string_display')):
        check(img.edge(retry,retry+offset) == code[label],label)


def registry_data(img,code,slots,data):
    cache = code['cache_arc_release']
    check(img.edge(cache,cache+10) == slots['rocksdb_cache_destroy'],'cache destruction')
    retry = code['retry']
    for delta,name in ((0x97,'format_inner'),(0x1ed,'lock'),(0x218,'lock'),
                       (0x201,'unlock'),(0x22c,'unlock')):
        check(img.edge(retry,retry+delta) == slots[name],name)
    names = img.edge(retry,retry+0x2d)
    check(img.in_section(names,'.bss') and img.in_section(names+31,'.bss') and
          not any(names <= pos < names+32 for pos in img.dynamic | img.imports),
          'zero-initialized registry')
    for delta,off in ((0x9e,8),(0xb9,0),(0x174,8),(0x18c,0)):
        check(img.edge(retry,retry+delta) == names+off,'same registry')
    data['names'] = img.record('data.names',names,'retry mutex and both insertion trees',
                               tree=hex(names+8),size=32)
    sep = img.edge(retry,retry+0x87)
    check(img.read(sep,len(SEP)) == SEP and img.edge(retry,retry+0x15d) == sep,'separator')
    data['separator'] = img.record('data.separator',sep,'both retry paths',bytes=SEP.hex())
    path = b'base/src/singleton_set.rs'
    for key,literal,line in (('duplicate',DUPLICATE,12),('missing',MISSING,46)):
        msg = only(img.find(literal),key)
        data[key] = img.record('data.'+key,msg,'unique panic literal',bytes=literal.hex())
        span = struct.pack('<QII',len(path),line,13)
        loc = only((a for a,file in img.dynamic.items() if img.in_section(a,'.data.rel.ro')
                    and img.in_section(file,'.rodata') and img.read(a+8,16)==span
                    and img.read(file,len(path))==path),key+' location')
        label = key+'_location'
        data[label] = img.record('data.'+label,loc,'unique panic Location',
                                 file=path.decode(),line=line,column=13)


def incoming(img,code):
    # Operands, not instruction starts. The destructor is reached from
    # OwnedDbDir::new, checked after placement of that complete caller.
    for i,base,at in (
        (0,0x5b80150,0x5b8026b), (0,0x5b722c0,0x5b72355),
        (1,0x3915d30,0x3915eb5), (1,0x434b9f0,0x434bb33),
        (2,0x3915d30,0x3915ee5), (2,0x434b9f0,0x434bb5f),
        (3,0x37befd0,0x37bf00d), (4,0x51cf360,0x51d04c1),
        (5,0x5a64aa0,0x5a68243), (5,0x5a6bfb0,0x5a6c041),
        (6,0x51cf360,0x51d04b2), (7,0x543e5b0,0x543e63f),
    ):
        dest = img.edge(base,at)
        check(img.refs(base)[at][1].mnemonic == 'call','expected caller')
        check((img.dynamic[dest] if i == 0 else dest) == STARTS[i], 'incoming caller')
    check(code['owner_inner_drop']==STARTS[8], 'destructor position')
