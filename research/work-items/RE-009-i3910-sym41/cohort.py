"""Recover a closed local run of sequence error methods with the two callers absent."""
from bisect import bisect_left
from collections import Counter
from outside import *
from ingress import signed_words
from capture import mask

NARROW={1903:('b128',407,1523),1906:('b64',399,1487),
        1975:('h64',386,1528),2038:('h128',407,1577)}
TAGS={BINARY:'b256',HEX:'h256'}
TABLE={BINARY:1838,HEX:2002}
SMALL=(26,48,70,82,92)
LARGE=(30,52,74,86,96)


def candidates(s,typed):
    pairs={}
    peer=[]
    common=[]
    for p,tag in FAMILY.items():
        r=typed['roles'][tag]
        obj=r['parent_source']
        body=s.c[p]['raw']
        check(mask(body,obj['fields'])==bytes.fromhex(obj['code']),'complete parent object')
        refs=operands(s.md,body,p)
        expected=refs[TABLE[p]]
        child=r['child_source']
        check(obj['fields'][str(TABLE[p])]==child['fields']['30'],'same Expected symbol')
        check((child['code'],child['fields'])==(r['second_source']['code'],r['second_source']['fields']),'typed children')
        for k,name,kind in zip(FIELDS[p],r['children'],('9SeqAccess','15SeqDeserializer')):
            check(kind in name and '9visit_seq' in name and obj['fields'][str(k)]==[4,-4,name],'generic sequence')
        check(tuple(sorted(map(int,child['fields'])))==LARGE,'field list')
        choices=s.match(bytes.fromhex(child['code']),LARGE)
        selected=[q for q in choices if s.refs(q)[30]==expected]
        check(len(selected)==2,'pair by table')
        check(s.refs(selected[0])==s.refs(selected[1]),'complete shared tuple')
        pairs[p]=selected
        peer.append([p,expected,[(q,s.refs(q)[30])for q in choices]])
        common.append([s.refs(selected[0])[k]for k in LARGE[1:]])
    check(common[0]==common[1] and len(set(sum(pairs.values(),[])))==4,'cross-role common tuple')
    # An independent ancestor of each shared target already occurs in the
    # hexadecimal caller, except the static invalid-type template.
    hexrefs=operands(s.md,s.c[HEX]['raw'],HEX)
    for x,y in [(52,2027),(74,2052),(96,2074)]:
        r=typed['roles']['hex']
        check(r['child_source']['fields'][str(x)]==r['parent_source']['fields'][str(y)] and
              s.refs(pairs[HEX][0])[x]==hexrefs[y],'reused external binding')
    return pairs,peer,common[0]


def run(s,pairs,common,small_hash):
    def eligible(q):
        n=s.sizes[q]
        if n not in (105,116):
            return False
        fields=SMALL if n==105 else LARGE
        edges=s.refs(q)
        if sorted(edges)!=list(fields) or [edges[k]for k in fields[1:]]!=common:
            return False
        if n==105:
            return sha(mask(s.body(q),fields))==small_hash
        return any(q in pair for pair in pairs.values())
    middle=bisect_left(s.ordered,min(sum(pairs.values(),[])))
    l=r=middle
    while eligible(s.ordered[l-1]):
        l-=1
    while eligible(s.ordered[r]):
        r+=1
    slots=s.ordered[l:r]
    exterior=signed_words(s,slots)
    labels={}
    for p,t in TAGS.items():
        for q in pairs[p]:
            labels[q]=t+'?'
    check(len(slots)==22 and set(labels)<=set(slots),'sequence run')
    i=0
    details=[]
    for q,end in zip(slots,s.ordered[l+1:r+1]):
        check(end==q+((s.sizes[q]+15)&~15),'aligned run')
        uses=[(p,k) for target,_,_,p,k,ok in exterior if ok and target==q]
        tab=s.refs(q)[26 if s.sizes[q]==105 else 30]
        method=s.dyn[tab+24]
        if q not in labels:
            check(len(uses)==1,'single observed incoming edge')
            owner,k=uses[0]
            size=s.sizes[owner]
            if size in NARROW:
                tag,a,b=NARROW[size]
                check(k in (a,b),'narrow field offset')
                labels[q]=tag+('a' if k==a else 'c')
                check(s.sizes[method]==(58 if tag[0]=='b' else 62),'width method')
                if tag[0]=='b':
                    width=unpack_from('<Q',s.get('.rodata',s.refs(method)[14],8))[0]
                else:
                    check(s.body(method)[11:15]==bytes.fromhex('48c70424'),'hex width instruction')
                    width=i32(s.body(method),15)*8
                check(width==int(tag[1:]),'narrow width')
            else:
                check(s.sizes[method]==25 and s.get('.rodata',s.refs(method)[14],16)==b'field identifier',
                      'field identifier method')
                labels[q]='k'+str(i)
                i+=1
        else:
            check(not uses,'retained caller redaction')
        details.append(dict(label=labels[q],address=q,size=s.sizes[q],uses=uses,table=tab,method=method,
                            masked=sha(mask(s.body(q),s.refs(q)))))
    ordered=[labels[q]for q in slots]
    check(i==10 and len(set(ordered))==20,'ten field witnesses')
    bits=''.join(str(int(ordered.index(tag+'a')>ordered.index(tag+'c')))for tag,_,_ in NARROW.values())
    return dict(slots=ordered,methods=details,visible_order=bits,exterior=exterior)


def displayed(s,typed):
    out={}
    for p,tag in FAMILY.items():
        obj=typed['roles'][tag]['parent_source']
        peers=s.match(bytes.fromhex(obj['code']),tuple(sorted(map(int,obj['fields']))))
        check(len(peers)==2,'two exterior peers')
        out[tag]=[[q,*[s.refs(q)[k]for k in FIELDS[p]]]for q in peers]
    return out
