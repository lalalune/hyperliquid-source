"""#115 NV broadcast construction, publication, lag, wakeups and teardown."""
import hashlib
import json
import struct
import sys
import capstone as cs

from bus import Bus, HERE, SHA256, load_image, RECV
from schedules import tables

SLOTS={
    0x64e01e8:0x5ce57c0,0x64e0ae8:0x5c9b830,0x64e0990:0x1629690,
    0x64e13a0:0x5cf2150,0x64e0858:0x5cf2d30,0x64ebf98:0x5a8e5b0,
    0x64e4f98:0x5a8d7c0,0x64e4fa0:0x5a8b3e0,0x64e4cb8:0x5a8e7c0,
}
REF={
    0x5a8619f:0x64b91f8,0x5a861ae:1000,0x5a861b3:0x5964590,
    0x59645f2:0x4e00a30,0x596460a:136,0x596463f:1,0x596464b:0,0x596464f:1,
    0x5a80ede:0x5963aa0,0x5a80eeb:0x5a80fe1,0x5a80fe9:0x5a81590,
    0x5a81597:0x93b8fe,0x5a815a3:0x4ece1f0,0x5963ad2:0x5963b78,
    0x5963b32:0x5963b40,0x5963b3b:0x5956b80,0x5963b66:0x5963c70,0x5963be6:0x64b68f8,
    0x5956b98:0x64e4f98,0x5956bbb:0x64e4fa0,0x5956bd9:0x64e4cb8,
    0x5a8124c:0x5a81273,0x5a81262:1,0x5a8126e:0x5963c70,
    0x5a826bc:0x939ab4,0x5a8273f:0x939b40,0x5a82813:0x939b50,0x5a828d7:0x5a86efb,
    0x5a86f90:0x59d6520,0x59d653f:0x59640e0,0x59d6549:0x937a10,
    0x5964132:0x59641b3,0x596419a:0x59641d1,0x59641e6:0x5964222,
    0x596420b:0x596427c,0x5964227:0x5964251,0x5964270:0x59642ca,0x5964276:0x59642ca,
    0x5964306:0x5964342,0x5964411:0x64b6970,0x59d65e8:0x59d6602,0x59d65f5:0x5956b80,
    0x5a86fa1:0x5a8865a,0x5a87080:0x5a8724f,0x5a8708a:0x5a872ea,
    0x5a8713b:0x93b8ae,0x5a87202:0x430c9f,0x5a87211:0x64e0ae8,0x5a8724a:0x5a86dff,
    0x5a8739f:0x93b9d4,0x5a8743d:0x43bf66,0x5a8744c:0x64e0ae8,
    0x5a87467:0x5a87a05,0x5a87a20:2,0x5a87a35:0x3fb999999999999a,
    0x5a87a4d:0x5a8506f,0x5a8507d:0x5a2f550,0x5a2f59e:0x5a2f760,
    0x5a2f8f0:0x64e13a0,0x5a2f980:0x64e0858,0x5a850e2:0x5969290,
    0x5a850f3:0x64ebf98,0x5a85107:0x5a404e0,0x5a85126:0x5a84ac8,0x5a8512c:0x5a84b4c,
    0x5969301:0x64e01e8,0x5969307:1,0x596934f:0x59640e0,0x596937c:0x5956b80,
    0x59693bb:0x64b6e70,0x59693e8:0x64b6e88,
}

TABLES={
    0x937a10:[0x59d6559,0x59d65b4,0x59d6565,0x59d6582],
    0x939ab4:[0x5a826cc,0x5a82a96,0x5a82a89,0x5a82766,0x5a82725,0x5a8279e,0x5a826fb,0x5a826f6],
    0x939b40:[0x5a82754,0x5a82af0,0x5a82ab5,0x5a827f9],
    0x939b50:[0x5a82823,0x5a82b54,0x5a82b3d,0x5a828d7],
}

def read(im,pc,n):
    off=im.offset(pc)
    return im.blob[off:off+n]


def evidence(run):
    im=run.image
    rel=im.relative()
    for k,v in SLOTS.items():
        assert rel[k]==v,(hex(k),hex(rel[k]))
    for pc,targets in TABLES.items():
        for i,dest in enumerate(targets):
            assert pc+struct.unpack('<i',read(im,pc+4*i,4))[0]==dest
    for pc,literal in [(0x93b8ae,b'gossip stream fell behind, dropped oldest messages'),
                       (0x93b8fe,b'client block receiver closed'),
                       (0x93b9d4,b'forward_client_blocks no more blocks from reader, reconnecting to a new peer'),
                       (0x430c9f,b'\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x10 @@ [n_dropped: \xc0\x13] @ [peer_node_ip: \xc0\x03]\n\n\0'),
                       (0x43bf66,b'\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x16 @@ [current_node_ip: \xc0\x03]\n\n\0')]:
        assert read(im,pc,len(literal))==literal,hex(pc)
    locations={}
    for pc,suffix,line,col in [(0x64b91f8,'node/src/nv_stream.rs',199,44),
                               (0x64b68f8,'tokio/src/sync/broadcast.rs',677,24),
                               (0x64b6970,'tokio/src/sync/broadcast.rs',1281,20),
                               (0x64b6e70,'tokio/src/sync/broadcast.rs',1590,9),
                               (0x64b6e88,'tokio/src/sync/broadcast.rs',1609,45)]:
        loc=im.location(pc,rel)
        assert loc[0].endswith(suffix) and loc[1:]==(line,col)
        locations[hex(pc)]=loc
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    machines=[run.machine]
    reached=set.union(*(m.seen for m in machines))
    ops,fdes={},{}
    chosen=set(REF)|reached
    for start in sorted({im.fde(pc)[0] for pc in chosen|reached}):
        _,end=im.exact_fde(start)
        blob=read(im,start,end-start)
        decoded=list(md.disasm(blob,start))
        assert sum(op.size for op in decoded)==len(blob),hex(start)
        hits=[op for op in decoded if op.address in reached]
        for op in hits:
            for m in machines:
                if op.address in m.seen:
                    assert m.cache[op.address].size==op.size
        ops.update((op.address,op) for op in decoded)
        fdes[hex(start)]=dict(end=hex(end),file=im.offset(start),instructions=len(decoded),
            visited=len(hits),sha256=hashlib.sha256(blob).hexdigest())
        if start in (0x5963aa0,0x59640e0,0x59d6520,0x5969290):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,tables={hex(k):list(map(hex,v)) for k,v in TABLES.items()},
        slots={hex(k):hex(v) for k,v in SLOTS.items()},
        instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in reached]
                      for pc in sorted(chosen)},
        steps=sum(m.steps for m in machines),visited=len(reached)),ops



def digest(blob):
    return hashlib.sha256(blob).hexdigest()




def races(run):
    rows=[]
    for n,pc in [(0,0x596414b),(1028,0x5a87243)]:
        run.start()
        for _ in range(n):
            run.send('t')
        run.interleave=pc
        run.poll()
        assert run.interleave is None
        rows.append(dict(sent=n,interrupt=hex(pc),events=run.events,unread=run.check()))
    return rows


def controls(run,ops):
    out={}
    for pc,prepare,operation in [
        (0x5963ad2,'','t'),(0x5963b32,'full','t'),(0x5963d4b,'p','t'),
        (0x5964276,'p','p'),(0x5964227,'c','p'),(0x59641e6,'over','p'),
        (0x596420b,'over','p'),(0x59d65e8,'t','p'),(0x5a8708a,'over','p'),
        (0x5a87a35,'c','p'),(0x59692d0,'t','x'),(0x596931f,'t','x'),
        (0x5969363,'t','x'),
    ]:
        def trial(changes):
            run.start()
            steps={'t':lambda:run.send('t'),'c':run.close,'p':run.poll,'x':run.cancel}
            if prepare in ('over','full'):
                for _ in range(1024+int(prepare=='over')):
                    run.send('t')
            elif prepare:
                steps[prepare]()
            run.set_code_patch(changes)
            try:
                steps[operation]()
                read=run.memory.read
                return dict(trace=run.events,sent=run.sent,cursor=read(RECV+8,8),
                    first_owner=read(next(iter(run.owners))[1],8) if run.owners else None,
                    first_present=read(run.base+8,8),closed=read(run.shared+80,1))
            finally:
                run.set_code_patch({})
        op=ops[pc]
        if pc==0x5a87a35:
            i=op.size-2
            byte=op.bytes[i]^16
        else:
            assert op.mnemonic.startswith('j')
            i=int(op.bytes[0]==15)
            byte=op.bytes[i]^1
        before=trial({})
        after=trial({pc+i:byte})
        assert before!=after,hex(pc)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    return out


if __name__=='__main__':
    run=Bus(load_image())
    sizes=tables(run)
    interleavings=races(run)
    result,ops=evidence(run)
    result.update(counts=sizes,races=interleavings,checksums={'decisions.tsv':digest((HERE/'decisions.tsv').read_bytes())},
                  controls=controls(run,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
