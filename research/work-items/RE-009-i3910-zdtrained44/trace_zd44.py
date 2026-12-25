"""#115 only. Replay the table reader, match the writer and test the entropy path."""
import sys
from pathlib import Path
import json
from collections import Counter

H = Path('research/work-items/RE-009-i3910-zstd43')
sys.path.insert(0, str(H))
import trace43 as t
from trace43 import require, digest, encode, word, ro

G = Path(__file__).resolve().parent
Z = {
    0x6215f80:'ZSTD_loadCEntropy', 0x6216320:'ZSTD_compress_insertDictionary',
    0x620fc60:'ZSTD_loadDictionaryContent', 0x62170d0:'ZSTD_initCDict_internal',
    0x6218510:'ZSTD_compress_usingDict', 0x62189a0:'ZSTD_createCDict_advanced2',
    0x62197d0:'ZSTD_createCDict', 0x6219d50:'ZSTD_compress_usingCDict',
    0x6222180:'FSE_readNCount_body_default', 0x62228b0:'FSE_readNCount',
    0x628c970:'ZSTD_loadDEntropy', 0x629c060:'HUF_readDTableX2_wksp',
    0x629f0d0:'HUF_decompress1X_usingDTable', 0x629f1c0:'HUF_decompress4X_usingDTable',
    0x62a04b0:'ZSTD_decodeLiteralsBlock', 0x62a97b0:'ZSTD_buildFSETable',
    0x62a9af0:'ZSTD_buildSeqTable.constprop.0', 0x62a9ce0:'ZSTD_decodeSeqHeaders',
    0x62ab6c0:'ZDICT_isError', 0x62ab6d0:'ZDICT_finalizeDictionary',
    0x62abcd0:'ZDICT_trainFromBuffer', 0x62ac9d0:'ZDICT_optimizeTrainFromBuffer_fastCover',
}
R = {
    0x60b3c30:'AdvancedColumnFamilyOptionsC2Ev', 0x60b3fb0:'ColumnFamilyOptionsC2Ev',
    0x60e40e0:'CompressData', 0x60e5610:'CompressBlock', 0x60e6340:'CompressAndVerifyBlock',
    0x60e7200:'WriteMaybeCompressedBlock', 0x60e7880:'WriteBlockERKNS_5Slice',
    0x60e7e00:'WriteCompressionDictBlock', 0x60e8ab0:'BlockBasedTableBuilder3RepC2E',
    0x60eefa0:'BlockBasedTableBuilder5Flush', 0x60ef340:'EnterUnbufferedEv',
    0x60f0e70:'BlockBasedTableBuilder6Finish', 0x60f3200:'BlockBasedTableBuilderC2E',
    0x6186290:'MetaIndexBuilder3Add',
}
EDGES = {
    0x60b3fd9:0x60b3c30, 0x60f3477:0x60e8ab0, 0x60f0eb4:0x60eefa0,
    0x60f11a3:0x60ef340, 0x60ef822:0x62abcd0, 0x62abd1e:0x62ac9d0,
    0x60ef82d:0x62ab6c0, 0x60f071b:0x62ab6d0, 0x60f072a:0x62ab6c0,
    0x60f079e:0x62197d0, 0x6219972:0x62189a0, 0x6218f26:0x62170d0,
    0x6217308:0x6216320, 0x62163d6:0x6215f80, 0x62163fb:0x620fc60,
    0x6216047:0x62228b0, 0x62160bf:0x62228b0, 0x6216172:0x62228b0,
    0x60eff96:0x60e7880, 0x60e7917:0x60e6340, 0x60e656f:0x60e5610,
    0x60e5686:0x60e40e0, 0x60e4216:0x6219d50, 0x60e4247:0x6218510,
    0x60e79a7:0x60e7200, 0x60f0f1b:0x60e7e00, 0x60e7ec3:0x60e7200, 0x60e7e80:0x6186290,
    0x628cd4f:0x628c970, 0x628c9c9:0x629c060, 0x628ca0b:0x62228b0, 0x628ca6b:0x62a97b0,
    0x628ca9e:0x62228b0, 0x628caff:0x62a97b0, 0x628cb35:0x62228b0, 0x628cb86:0x62a97b0,
    0x62228b4:0x6222180, 0x62aa100:0x62a04b0, 0x62aa150:0x62a9ce0, 0x62a0b12:0x629f0d0,
    0x62a0baa:0x629f1c0, 0x62a9ebf:0x62a9af0, 0x62a9f3e:0x62a9af0,
}
RANGES = [
    (0x60b3fe3,0x60b4010),(0x60b4061,0x60b40c5),0x60e8ad2,0x60e9af2,(0x60e9b3e,0x60e9b9c),0x60e9bbd,
    0x60e9f2d,(0x60e9f3f,0x60e9f5c),(0x60f0eb9,0x60f0ec7),0x60ef363,(0x60ef37f,0x60ef397),
    0x60ef780,(0x60ef7b4,0x60ef7df),(0x60ef827,0x60ef84d),(0x60ef852,0x60ef868),0x60ef89c,0x60ef8a3,
    (0x60ef8f9,0x60ef932),(0x60f0678,0x60f069e),(0x60f0720,0x60f074a),
    (0x60f0772,0x60f07ab),(0x6216397,0x6216400),0x60e63bd,(0x60e64a1,0x60e64c4),
    (0x60e4114,0x60e413c),(0x60e41fc,0x60e424c),(0x60e7e1c,0x60e7e2f),
    (0x60e7e5e,0x60e7e85),(0x60e7e9f,0x60e7ec3),
    (0x628cc60,0x628cd04),(0x628cd10,0x628cda9),(0x628c998,0x628c9cf),
    (0x628ca03,0x628ca3b), (0x628ca7b,0x628cad8), (0x628cb14,0x628cb65),
    (0x628cb8b,0x628cbf7),(0x628b2d1,0x628b2e8),(0x62a04e5,0x62a0509),
    (0x62a0610,0x62a0623),0x62a0b00,(0x62a9db6,0x62a9e0e),(0x62a9f80,0x62a9f9e),
    (0x62a9e71,0x62a9ec4),(0x62a9ef1,0x62a9f43),(0x62a9b41,0x62a9b53),
    (0x62a9be0,0x62a9bfd),
]


def compiler(code, origin, fields):
    objects = json.loads((G/'objects.json').read_bytes())
    require(set(Z.values())==objects.keys(), 'fresh sections')
    reloc = Counter()
    for start,name in Z.items():
        fresh = objects[name]
        require(fresh['symbol']==origin[start]['symbol']==name and
                len(code[start])==fresh['size'], 'declaration '+name)
        require(fresh['fields']==[[o,k,n,a] for o,k,n,q,a in fields[start]], 'RELA '+name)
        raw = bytearray(code[start])
        for o,k,n,q,a in fields[start]:
            require(k in (2,4,9,42), 'unrecognized fixup '+str(k))
            reloc[k]+=1
            value = q+a-(start+o)
            require(word(raw,o)==value, 'field '+hex(start+o))
            bad = bytearray(raw[o:o+4])
            bad[0]^=1
            require(word(bad)!=value,'shift field '+hex(start+o))
            raw[o:o+4]=bytes(4)
        require(digest(raw)==fresh['sha256'], 'unlinked '+name)
        raw[0]^=1
        require(digest(raw)!=fresh['sha256'], 'body mutation '+name)
    return dict(hash=digest((G/'objects.json').read_bytes()), bytes=sum(len(code[x]) for x in Z),
                sections=len(objects), rela=dict(reloc))


def trace():
    require(t.uw.SHA256==t.TARGET, 'target')
    elf=t.uw.load_target()
    selected = {**R,**Z}
    old = t.ROOTS
    try:
        t.ROOTS = {**old,**selected}
        code,origin,fields,files = t.sources(elf)
    finally:
        t.ROOTS = old
    fresh=compiler(code, origin, fields)
    ins,edges = {},{}
    md=t.cs.Cs(t.cs.CS_ARCH_X86,t.cs.CS_MODE_64)
    for start in [*selected,0x628cc30,0x628afe0,0x62aa0a0]:
        end=start
        for pc,n,op,args in md.disasm_lite(code[start],start):
            require(pc==end,'instruction boundary')
            end+=n
            ins[pc]=(op+' '+args).strip()
            if pc not in EDGES:
                continue
            q=EDGES[pc]
            jump=(pc==0x62228b4)
            require(n==5 and op==('jmp' if jump else 'call') and pc+5+word(code[start],pc-start+1)==q,
                    'edge '+hex(pc))
            symbol,=[s for off,k,s,a,d in fields[start] if start+off==pc+1 and a==q and d==-4 and k in (2,4)]
            want=origin[q]['symbol']
            require(symbol.removeprefix('.text.').replace('C1E','C2E')==want, 'symbol '+symbol+' expected '+want)
            edges[hex(pc)]=[hex(start),hex(q),symbol]
            bad=bytearray(code[start][pc-start:pc-start+5])
            bad[1]^=1
            require(pc+5+word(bad,1)!=q, 'mutated call')
        require(end==start+len(code[start]), 'tail '+hex(start))
    require(len(EDGES)==len(edges), 'edge count')
    excerpts={}
    for span in RANGES:
        lo,hi=span if isinstance(span,tuple) else (span,span+1)
        require(lo in ins,'excerpt '+hex(lo))
        excerpts.update({hex(x):ins[x] for x in ins if lo<=x<hi})
    ext={}
    for pc,expected in [(0x60b3fe3,bytes.fromhex('f2ffffffff7f0000')),
                        (0x628cd64,bytes.fromhex('0100000001000000')),
                        (0x60ef83e,b'\0'),(0x60f073b,b'\0'),(0x60f0776,b'\0')]:
        q=pc+7+word(elf.body(pc,7),3)
        require(pc in ins and ro(elf,q,len(expected))==expected,'RIP literal '+hex(pc))
        ext[hex(pc)]=[hex(q),expected.hex()]
    pc=0x60e4120
    base=pc+7+word(elf.body(pc,7),3)
    slots=[base+word(ro(elf,base+4*i,4)) for i in range(8)]
    require(base==0x979c00 and [i for i,a in enumerate(slots) if a==0x60e4170]==[7] and
            ins[0x60e4138]=='cmp al, 0x40' and ins[0x60e413a]=='je 0x60e4170','writer tags')
    require([ins[x] for x in (0x628cd10,0x628cd16,0x628cd49,0x628b2dc,0x628cbf0)]==
            ['cmp r12, 7','cmp dword ptr [rbp], 0xec30a437','mov dword ptr [rbx + 0x75f8], eax',
             'cmp dword ptr [rbx + 0x75f8], ecx','mov rax, 0xffffffffffffffe2'],'ID and error')
    return dict(target=t.TARGET, reader=digest((H/'records.json').read_bytes()), files=files,
                fresh=fresh, bodies={hex(x):origin[x] for x in selected},
                edges=edges, constants=ext, writer_table=[hex(base),[hex(x) for x in slots]],
                instructions=excerpts)
