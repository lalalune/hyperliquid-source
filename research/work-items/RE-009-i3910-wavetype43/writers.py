"""Disjoint receiver and named MessagePack writer witnesses for 20-byte leaves."""

from hidden import at_target,check,one,sha
from twin import leaves,pair_inputs

# Visit parent, distinct descriptor index, receiver offset, field name, writer route.
# In Locus the visitor consumes a projection of references, so offsets are those of
# the reference slots, not the underlying main Exchange. Names are matched in order.
LOCUS=0x3d2a000
STAKING=0x3d26c30
AGENTS=0x3d25960
SUB=0x37b96a0
ACTION=0x3d26420
MISC=0x3d25f00
EXCHANGE=0x5480950
C_WRITER=0x56751e0
AG_WRITER=0x4d6fce0
SUB_WRITER=0x4d6e720
DELAY=0x4d74f40
OTHER=0x5675850
# Control suites include repeated use of the *same* descriptor in jail_until / signer.
FIELDS=[
    (STAKING,1,0x2d8,"allowed_validators",[C_WRITER,0x52c0a80]),
    (STAKING,3,0x2f0,"broadcasters",[C_WRITER,0x52e24f0]),
    (STAKING,4,0xd0,"validator_to_profile",[C_WRITER,0x4da9f80,0x52be510]),
    (STAKING,10,0x1a8,"jail_until",[C_WRITER,0x5678d30,0x52861a0]),
    (STAKING,11,0x1e8,"retired_signers",[C_WRITER,0x56739b0,0x52e9950]),
    (STAKING,13,0x208,"validator_to_staged_rewards",[C_WRITER,0x56789c0,0x52bd960]),
    (STAKING,14,0x228,"user_states",[C_WRITER,0x56733f0,0x52a2760]),
    (STAKING,18,0x288,"validator_to_state",[C_WRITER,0x5675e90,0x52d60f0]),
    (MISC,0,0x60,"uta",[OTHER,0x52b8430]),
    (MISC,9,0x80,"vpv",[OTHER,0x56762d0,0x52845b0]),
    (ACTION,2,0x40,"ldb",[DELAY,0x527ae10]),
    (0x44e7090,4,0x180,"dvs",[0x5afb950,0x4da96b0,0x52afae0]),
    (LOCUS,4,32,"ust",[EXCHANGE,0x52b2230]),
    (LOCUS,7,56,"uaR",[EXCHANGE,0x5678ae0,0x52bab90]),
    (LOCUS,9,72,"qus",[EXCHANGE,0x5677400,0x52ca1d0]),
    (LOCUS,11,88,"uac",[EXCHANGE,0x5678c70,0x52d4c90]),
    (LOCUS,12,96,"vlt",[EXCHANGE,0x5673e00,0x52d78b0]),
    (0x3d29410,2,64,"pgp",[0x5676590,0x5290590]),
    (AGENTS,0,0,"user_to_main_agent",[AG_WRITER,0x52c9980]),
    (AGENTS,1,72,"user_to_extra_agents",[AG_WRITER,0x5272000]),
    (AGENTS,2,144,"agent_to_user",[AG_WRITER,0x52a0ac0]),
    (AGENTS,3,216,"address_to_nonce_set",[AG_WRITER,0x52d8d30]),
    (AGENTS,4,288,"user_to_pending_agent_removals",[AG_WRITER,0x52a7fc0]),
    (SUB,0,0,"user_to_sub_accounts",[SUB_WRITER,0x52962f0]),
    # Two disjoint controls, outside the requested subject set.
    (ACTION,1,0x20,"user_to_n_delayed_actions",[DELAY,0x528b320]),
    (SUB,1,0x48,"sub_account_to_master",[SUB_WRITER,0x52b5fc0]),
]
# Distinct interpretations of one shared writer pair. These are hypotheses about
# owner roles, not claims that the serializer alone identifies a nominal type.
MAP_CLASS={
    "jail_until":"signer", "retired_signers":"signer",
    "validator_to_staged_rewards":"validator", "validator_to_profile":"validator",
    "validator_to_state":"validator", "dvs":"validator", "vpv":"validator",
    "user_states":"user", "uta":"user", "uaR":"user", "ldb":"user",
    "vlt":"address",
}
KEY_WRITERS=((0x531fe80,0x5320910),(0x53231c0,0x5324830))
KEY_NAME=("user","address")


def instruction(i):
    return [i.address,i.bytes.hex(),i.mnemonic,i.op_str]


def calls(v,p,d):
    return [i for i in v.code(p) if (i.mnemonic.startswith("j") or i.mnemonic=="call")
            and i.op_str==hex(d)]


def literal(v,p,text):
    out=[]
    for j,i in enumerate(v.code(p)):
        if i.mnemonic!="lea" or "rip" not in i.op_str:
            continue
        x=at_target(i.bytes,i.address,i.size-4)
        if not (v.base[".rodata"]<=x<v.base[".rodata"]+len(v.parts[".rodata"])-len(text)):
            continue
        if v.at(x,len(text),".rodata")==text.encode():
            ops=v.code(p)[j+1:j+9]
            size=next((w for w in ops if w.mnemonic=="mov" and w.op_str in
                       [reg+", "+(str(len(text)) if len(text)<10 else hex(len(text))) for reg in ("edx","ecx")]),None)
            if size:
                out.append([p,x,instruction(i),instruction(size)])
    return out


def dispatch(v,tables,root,slot):
    site,x=leaves(v,tables,root)[slot]
    code=v.code(root)
    j=one(i for i,t in enumerate(code) if t.address==site)
    return x,tables[x][2],[instruction(t) for t in code[j-2:j+2]]


def witness(v,tables,launches,row):
    root,idx,off,key,route=row
    roots=[]
    for pc in launches:
        roots.append(one([pc,i,p,x] for i,(p,x) in enumerate(leaves(v,tables,pc)) if tables[x][2]==root))
    check(roots[0][1]==roots[1][1],"two root projections")
    descriptor,child,read=dispatch(v,tables,root,idx)
    if off==0:
        check(read[1][3].endswith(", rdi"),"first receiver")
    else:
        check(read[0][3].endswith(f"[rdi + {off:#x}]") or read[0][2:]==["add",f"rdi, {off:#x}"],
              "receiver offset "+key)
    labels=[a for p in route[:-1] for a in literal(v,p,key)]
    label=one(labels)
    edges=[]
    for p,d in zip(route,route[1:]):
        refs=calls(v,p,d)
        if key=="jail_until" and p==C_WRITER:
            refs=[refs[0]]
        check(refs,"missing writer path "+key)
        edges.extend(instruction(i) for i in refs)
    loc=label[2][0]
    check(any(i[0]>loc and i[0]<label[0]+v.sizes[label[0]] for i in edges),"name after writer")
    # The first call in the path selects the field. Check its supporting data load.
    pc=route[0]
    lead=edges[0][0]
    source=[]
    if root==LOCUS:
        offset={"ust":0x968,"uaR":0x9f8,"qus":None,"uac":0x9b0,"vlt":0xa18}[key]
    else:
        offset=off
    if offset is not None:
        ops=v.code(pc)
        if not offset:
            source=[i for i in ops if lead-12<=i.address<lead and i.op_str=="rdx, r14"]
        else:
            source=[i for i in ops if pc<=i.address<lead and
                    (any(i.op_str.endswith(f"[{r} + {offset:#x}]") for r in ("r14","r15"))
                     or i.mnemonic=="add" and i.op_str==f"r14, {offset:#x}")]
        check(source,"missing serializer member "+key)
        source=[instruction(source[-1])]
    k=route[-1]
    lanes=[]
    for j in range(2):
        seq=sorted((i.address,j,i.bytes.hex(),d) for pair in KEY_WRITERS
                   for d in [pair[j]] for i in calls(v,k,d))
        lanes.append(seq)
    return dict(root=root,root_anchors=roots,receiver=off,slot=idx,read=read,descriptor=descriptor,
                child=child,literal=label,writer_data=source,writer=route,edges=edges,key_calls=lanes)


def collect(v,tables,scope,options):
    roots=(0x2b7f5b0,0x54423c0)
    check(len(pair_inputs(v,tables))==45,"launcher length")
    evidence={r[3]:witness(v,tables,roots,r) for r in FIELDS}
    fields={row["child"]:name for name,row in evidence.items()}
    check(len(fields)==len(evidence) and set(fields)-{p for p,o in scope}=={0x46a3480,0x3c57ad0},"field roles")
    # A single staking visitor descriptor is reused by two distinct name slots.
    stake={i.address-STAKING:i for i in v.code(STAKING)}
    seq=[stake[k] for k in (298,305,313,320,328)]
    check(seq[0].op_str.startswith("rdx, [rip") and seq[1].op_str.endswith(", rdx") and
          seq[2].op_str=="r8, [rdi + 0x1c8]" and seq[3].op_str.endswith(", r8") and
          seq[4].op_str.endswith(", rdx"),"staking shared descriptor")
    extra=one(literal(v,C_WRITER,"signer_to_last_manual_unjail_time"))
    second=calls(v,C_WRITER,0x5678d30)
    check(len(second)==2 and second[0].address<extra[2][0]<second[1].address,"two signer calls")
    check(any(i.op_str=="r8, [r15 + 0x1c8]" for i in v.code(C_WRITER)),"second signer receiver")
    # Disjoint map/set paths. Descriptor index counts distinct LEAs, not all members.
    paths={}
    def trace(pc,*slots):
        out=[]
        for idx in slots:
            x,q,read=dispatch(v,tables,pc,idx)
            out.append([pc,idx,x,q,read])
            pc=q
        paths[str(len(paths))]=out
        return x
    user=trace(ACTION,1,0)
    signer=trace(STAKING,9,2,0)
    validator=trace(STAKING,5,1,0)
    address=trace(0x3d22310,1)
    check(user==trace(STAKING,5,0,0),"user role")
    check(validator==trace(STAKING,5,0,1,0)==trace(0x41d61e0,1,0)==trace(0x3d2af30,0),"validator role")
    check(address==trace(0x3d24c20,2),"address role")
    classes=dict(user=user,signer=signer,validator=validator,address=address)
    check(len(set(classes.values()))==4 and tables[user]==tables[signer],"map aliases")
    # sub_account_to_master uses the same nominal visitor twice. In contrast
    # agent_to_user shares its second serializer only, in both output modes.
    l_user=trace(SUB,1,0)
    check(tables[l_user]==tables[user],"sub-account user")
    check(len(leaves(v,tables,fields_pc:=evidence["sub_account_to_master"]["child"]))==2 and
          fields_pc not in {p for p,k in scope},"exterior sub-account visitor")
    for i in range(2):
        uu=evidence["sub_account_to_master"]["key_calls"][i]
        au=evidence["agent_to_user"]["key_calls"][i]
        check([e[3] for e in uu]==[KEY_WRITERS[0][i]]*2 and
              [e[3] for e in au]==[KEY_WRITERS[1][i],KEY_WRITERS[0][i]],"key vs value orientation")
        check([e[0]-evidence["agent_to_user"]["writer"][-1] for e in au]==
              [e[0]-evidence["sub_account_to_master"]["writer"][-1] for e in uu],"writer position")
    records=[]
    for p,k in sorted(scope):
        key=fields[p]
        r=evidence[key]
        ordered=options[p,k]["ordered"]
        masks=scope[p,k]
        anchor=None
        if key in MAP_CLASS:
            role=MAP_CLASS[key]
            anchor=classes[role]
            first=r["key_calls"][0][0]
            check(first[3]==KEY_WRITERS[int(role=="address")][0],"map writer class")
            if len(ordered)>1:
                method="map-role"
            else:
                method="first-use+map-role"
            target=anchor
        elif key in ("allowed_validators","broadcasters","qus"):
            role="set"
            target=one(ordered)
            method="first-use"
        else:
            j=sorted(o for a,o in scope if a==p).index(k)
            pair=tuple(lane[j][3] for lane in r["key_calls"])
            role=KEY_NAME[KEY_WRITERS.index(pair)]
            anchor=l_user if role=="user" else address
            target=one(t for t in masks if tables[t]==tables[anchor])
            method="paired-writers"
        check(target in masks and target in ordered,"conflicting disjoint witness "+key)
        records.append(dict(start=p,offset=k,name=key,role=role,anchor=anchor,proof=method,
                            target=target,choices=masks,**options[p,k]))
    extra=dict(shared_signer=[instruction(i) for i in seq],second_label=extra,
               second_calls=[instruction(i) for i in second])
    return records,dict(fields=evidence,paths=paths,classes=classes,signer=extra)
