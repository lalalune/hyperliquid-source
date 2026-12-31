"""RE-007 #3916. What node #115's MessagePack reader of `Clearinghouse` needs, and what it fills in.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


ur=load("user_row_round_trip","RE-007-i3916-user-row-round-trip-115")
rt,us,ro,x,p,require,digest,blob=ur.rt,ur.us,ur.ro,ur.x,ur.p,ur.require,ur.digest,ur.blob
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ur.TARGET,"node #115")
READER=(0x1beb080,0x1bf03eb)
WRITER=0x4481380
SIZE=0x510
BUFFER=0x4000
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
# A function that returns the address of the thread's hasher keys. The
# interpreter cannot decode its `fs:` reads, so it is modelled.
ACCESSOR=(0x1879450,"48c7c1b0fbffff64488b0425000000004801c864807910007401c3")
# Functions entered on these inputs that the earlier packets do not list, with their ends.
CALLEES={
    0x17fbba0:0x17fbc24,0x5c4f120:0x5c4f136,0x5c4f1a0:0x5c4f329,
    0x14a9620:0x14a96ba,0x14b8e40:0x14b90fb,0x14b93c0:0x14b967b,0x15140f0:0x1514159,0x1514410:0x1514479,
    0x1529cc0:0x1529cd9,0x1529d00:0x1529d19,0x155d280:0x155d2e9,0x1560950:0x1560969,0x15ebb90:0x15ebba0,
    0x167fa70:0x167fe99,0x17b4fb0:0x17b51c9,0x17b9270:0x17b9505,0x17ca1c0:0x17ca403,0x17cd340:0x17cdd0f,
    0x17d0760:0x17d0a2e,0x17db330:0x17db616,0x17e9a80:0x17e9d6c,0x17ecec0:0x17ee5c7,
    0x187d530:0x187d55b,0x1888dd0:0x1888e3e,0x189db00:0x189de5f,0x189e700:0x189e81e,0x18a4100:0x18a43e1,
    0x18a4550:0x18a48ad,0x18a7b40:0x18a7d60,0x18a8500:0x18a859b,0x18a9250:0x18a92eb,0x18b87f0:0x18b888d,
    0x18b99a0:0x18b9a26,0x18b9b50:0x18b9bed,0x18ba880:0x18ba945,0x18bb3f0:0x18bb476,0x18bbbc0:0x18bbc40,
    0x18bc320:0x18bc417,0x18e8b10:0x18e9329,0x1923c70:0x1924489,0x1932410:0x1932d5a,0x1958030:0x1959681,
    0x19a6a50:0x19a7269,0x19b9fe0:0x19ba7f9,0x19bc3a0:0x19bcb90,0x1a1b680:0x1a1be99,0x1a38190:0x1a389a9,
    0x1a389b0:0x1a391c9,0x1a568d0:0x1a5901f,0x1a88450:0x1a89f1a,0x1a89f20:0x1a8a739,0x1ab1a90:0x1ab2396,
    0x1ae06e0:0x1ae0dc9,0x1b258c0:0x1b27f5d,0x1b2a7f0:0x1b2dc0a,0x1b43630:0x1b43e49,0x1b51f00:0x1b525e9,
    0x1b675b0:0x1b67dc9,0x1b8ddb0:0x1b8e4f4,0x1bd8050:0x1bd9a32,0x1bdc940:0x1bdd0f1,0x1bf2220:0x1bf2a39,
    0x1c0c170:0x1c0da53,0x1c0da60:0x1c0e279,0x1c39fd0:0x1c3a7e9,0x1c3a7f0:0x1c3d1e9,0x22acc70:0x22acd58,
    0x2326460:0x23264a2,0x2444c50:0x2444f92,0x2476150:0x24761db,0x24a7c50:0x24a7c63,0x24d03e0:0x24d052e,
    0x24d0dd0:0x24d0f17,0x24d1620:0x24d178a,0x24d2860:0x24d29a7,0x24d2f20:0x24d306e,0x24d31f0:0x24d3337,
    0x24d49f0:0x24d4b5a,0x24d75a0:0x24d7718,0x24fb0a0:0x24fb262,0x24fb480:0x24fb622,0x251ae40:0x251aed0,
    0x25e1e80:0x25e1e91,0x25e1f20:0x25e1f31,0x267bc10:0x267be12,0x268ada0:0x268afe9,0x269ee20:0x269ee31,
    0x26e63c0:0x26e643a,0x2746cf0:0x274707c,0x2749ff0:0x274a03e,0x2787a20:0x2787b66,0x2787c20:0x2787d19,
    0x27ce080:0x27ce3c0,0x27d67f0:0x27d6a23,0x27d9e10:0x27d9ffa,0x27de0d0:0x27de2ee,0x27e21c0:0x27e249f,
    0x27e9750:0x27e9a2f,0x27ecde0:0x27ecfca,0x27fa0c0:0x27fa2aa,0x27ff170:0x27ff38f,0x2801ae0:0x2801ce5,
    0x280a050:0x280a23a,0x280a240:0x280a4dd,0x2817d20:0x28180e6,0x29a08c0:0x29a08d1,0x29af3c0:0x29af3ed,
    0x2b94d80:0x2b94dc3,0x2bc8ef0:0x2bc8f01,0x2d143d0:0x2d144e1,0x2d9b480:0x2d9b63c,0x2d9ed80:0x2d9ef1a,
    0x2d9f270:0x2d9f44e,0x2da0580:0x2da071a,0x2da0cd0:0x2da0e8a,0x2da2dc0:0x2da2f5a,0x2da3b70:0x2da3d0a,
    0x2da6060:0x2da61fe,0x2da6db0:0x2da6f47,0x2da9710:0x2da98a7,0x2da9ee0:0x2daa07a,0x2daae00:0x2daafc7,
    0x2dab8b0:0x2daba6b,0x33cb6f0:0x33cba4e,0x33cbe20:0x33cc0eb,0x33cee10:0x33cf0db,0x33cf0e0:0x33cf3a7,
    0x33d1900:0x33d1bcb,0x33d66f0:0x33d69b7,0x33d6f60:0x33d722b,0x33e2660:0x33e291b,0x33e5730:0x33e59f7,
    0x33e8cc0:0x33e8f8b,0x33ed580:0x33ed847,0x33f6300:0x33f65cb,0x33fa600:0x33fa8cb,0x33fbda0:0x33fc05b,
    0x33fe800:0x33feacb,0x3400b80:0x3400e4b,0x3413260:0x341351b,0x3413520:0x34138db,0x3417c10:0x3417ed7,
    0x3418a20:0x3418cdb,0x3418ce0:0x3418f9b,0x3423120:0x34233b4,0x3430510:0x34307d7,0x3438730:0x34389eb,
    0x3443a90:0x3443d5b,0x34452f0:0x34455bb,0x344ada0:0x344b06b,0x34513c0:0x34516b8,0x3451c60:0x3451f2b,
    0x346b040:0x346b30b,0x3472360:0x3472627,0x3477170:0x3477520,0x3479aa0:0x3479d67,0x3480ac0:0x3480d87,
    0x348e400:0x348e6bb,0x3499990:0x3499c5b,0x34a0bb0:0x34a0f37,0x35d9f00:0x35d9f74,0x35da170:0x35da1e4,
    0x35da8b0:0x35da924,0x35da9a0:0x35daa14,0x35dac10:0x35dac84,0x35dbc80:0x35dbcf4,0x35dda10:0x35dda84,
    0x35dde60:0x35dded4,0x35de3b0:0x35de424,0x35de5b0:0x35de624,0x35dea30:0x35deaa4,0x35df090:0x35df104,
    0x35df290:0x35df304,0x35dfaf0:0x35dfb64,0x35e0e90:0x35e0f0a,0x366ff50:0x36703f2,0x36cceb0:0x36ccec9,
    0x37c4aa0:0x37c4c77,0x37da2b0:0x37da324,0x37daab0:0x37dab19,0x37dc820:0x37dc889,0x37dd6e0:0x37dd749,
    0x37ddf70:0x37ddfea,0x37de440:0x37de4a9,0x37debd0:0x37dec4a,0x37df0f0:0x37df159,0x37dfbd0:0x37dfc39,
    0x37e0440:0x37e04a9,0x37e1520:0x37e1589,0x37e29b0:0x37e2a19,0x38b8ee0:0x38b9390,0x38db620:0x38db639,
    0x38db7a0:0x38db7b9,0x38db800:0x38db819,0x38db900:0x38db919,0x38db960:0x38db979,0x38db980:0x38db999,
    0x38db9e0:0x38db9f9,0x38dbb20:0x38dbb39,0x38dbce0:0x38dbcf9,0x38dbef0:0x38dc2b4,0x3919330:0x39194bb,
    0x3919be0:0x3919d7a,0x391a550:0x391a6ea,0x3b98b30:0x3b98baa,0x3c408d0:0x3c40ce7,0x3c4d890:0x3c4d8a9,
    0x3c6e980:0x3c6ea5b,0x3c6f170:0x3c6f24b,0x3c6f330:0x3c6f40b,0x4125e20:0x4125f33,0x4126a10:0x4126b23,
    0x412e980:0x412ec9f,0x4135360:0x413569f,0x4139800:0x4139b3f,0x41439c0:0x4143cdf,0x414d3e0:0x414d72c,
    0x414e930:0x414ec6f,0x4151980:0x4151c9f,0x4154e10:0x415512f,0x415ae30:0x415b16f,0x4163250:0x416356f,
    0x416b080:0x416b3bf,0x4173390:0x417372a,0x4173730:0x4173a6f,0x4177e10:0x417805d,0x41845b0:0x41848ef,
    0x41956a0:0x41959bf,0x4199380:0x419944d,0x41997b0:0x4199812,0x41d9930:0x41d9999,0x41d9a10:0x41d9a79,
    0x41d9b70:0x41d9bd9,0x41d9be0:0x41d9c49,0x41d9c50:0x41d9cb9,0x41daa00:0x41daa7a,0x41db3f0:0x41db459,
    0x4207ed0:0x420847d,0x4228e20:0x4228e39,0x4228fb0:0x4228fc9,0x42291c0:0x42291d9,0x4229280:0x422930d,
    0x42294c0:0x42294d9,0x4229540:0x42295cd,0x4229cc0:0x4229ec9,0x43e1ff0:0x43e206a,0x43e21f0:0x43e2259,
    0x43e3800:0x43e387a,0x44dbfb0:0x44dbfc9,0x44dc7d0:0x44dc7e9,0x44dca50:0x44dca69,0x44f6f40:0x44f76ba,
    0x44f8850:0x44f8971,0x44f8980:0x44f8a45,0x44f8be0:0x44f8cdc,0x44f8df0:0x44f8ec2,0x44fa720:0x44fa82f,
    0x44fb400:0x44fb485,0x44fbe10:0x44fbea8,0x44fc140:0x44fc1a9,0x44fcf60:0x44fd058,0x45adde0:0x45ade5a,
    0x45ae6e0:0x45ae749,0x45afbf0:0x45afc6a,0x46a6b50:0x46a6c78,0x46dd7f0:0x46dd803,0x46dd930:0x46dd949,
    0x46de1d0:0x46de1e9,
}
# Relocation slots read on these inputs that the earlier packets do not list.
SLOTS=(
    0x641f0e0,0x643aef0,0x643af00,0x643af10,0x64dfee0,
    0x63fc800,0x63fc8c0,0x63fe208,0x641ce88,0x641f960,0x64657b8,0x64657f8,0x6465938,0x6465d78,
    0x64660b8,0x6466278,0x64665f8,0x6466798,0x6466878,0x64668d8,0x6466978,0x6466a58,0x6466d98,
    0x6466dd8,0x6466ff8,0x646aca8,0x646b108,0x646b248,0x646bc08,0x646be88,0x646c3a8,0x646c528,
    0x646ce88,0x646cf08,0x646d208,0x646d4e8,0x646d6c8,0x6474850,0x6482ab0,0x6482ad0,0x6482d50,
    0x6482d70,0x64830b0,0x64833b0,0x64834b0,0x6488b18,0x6489578,0x6489878,0x6490628,0x6490708,
    0x6490728,0x64df720,0x64dfec0,0x64dff70,0x64e2228,0x64e2588,0x64e2638,0x64e2690,0x64e2710,
    0x64e28b0,0x64e2a68,0x64e2ca8,0x64e2ce8,0x64e2d18,0x64e2eb8,0x64e31a0,0x64e3278,0x64e3298,
    0x64e3678,0x64e37a8,0x64e37b0,0x64e37b8,0x64e3ae8,0x64e3af8,0x64e3b50,0x64e3b88,0x64e3cb8,
    0x64e3e58,0x64e40f8,0x64e4118,0x64e4208,0x64e42a0,0x64e4368,0x64e4380,0x64e4858,0x64e4888,
    0x64e4938,0x64e4a30,0x64e4a40,0x64e4b90,0x64e4b98)


class House(ur.Rows):
    """The machine of user-row-round-trip plus the reader and the writer of `Clearinghouse`."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|{READER[0],WRITER,ACCESSOR[0]}|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        require(blob(image,ACCESSOR[0],len(ACCESSOR[1])//2).hex()==ACCESSOR[1],"accessor")

    def step(self,row):
        if row.va==ACCESSOR[0]:
            # Model: the keys are taken as set; the address of a block holding them is returned.
            m=self.memory
            block=self.take(0x20)
            m.write(block,8,self.hasher[0])
            m.write(block+8,8,self.hasher[1])
            m.write(block+0x10,8,1)
            self.regs[x.RAX]=block
            back=m.read(self.regs[x.RSP],8)
            self.regs[x.RSP]+=8
            return back
        return super().step(row)

    def read(self,raw,fill=rt.POISON):
        """Run the reader. Returns (address of the value, None) or (None, refusal)."""
        m=self.memory
        source,record,out=self.take(len(raw)+16),self.take(0x40),self.take(SIZE+0x40)
        m.put_bytes(source,raw)
        # The reader's record as in user-states-round-trip: input pointer and
        # length at +0x10 and +0x18, no marker held, depth left at +0x22.
        rt.put(m,record,fill,fill,source,len(raw))
        m.write(record+0x20,2,1)
        m.write(record+0x22,2,rt.DEPTH)
        self.run(READER[0],{x.RDI:out,x.RSI:record})
        require(m.read(record,8)==fill and m.read(record+8,8)==fill,"record words +0 and +8 are not written")
        if m.read(out,8)!=rt.ERR:
            require(m.read(record+0x18,8)==0,"input used up")
            return out,None
        kind=m.read(out+8,1)
        if kind==6:
            return None,m.bytes_at(m.read(out+0x18,8),m.read(out+0x20,8)).decode()
        return None,f"error kind {kind}"

    def write(self,at,named):
        m=self.memory
        buffer,writer,out=self.take(BUFFER),self.take(64),self.take(64)
        rt.put(m,writer,BUFFER,buffer,0,0)
        # Byte +0x1b selects names for struct fields.
        m.write(writer+0x1b,1,int(named))
        self.run(WRITER,{x.RDI:out,x.RSI:at,x.RDX:writer})
        require(m.read(out,8)==us.OK,"the writer returned Ok")
        require(m.read(writer,8)==BUFFER and m.read(writer+8,8)==buffer,"the output buffer never grows")
        return m.bytes_at(buffer,m.read(writer+0x10,8))

    def trip(self,raw,fill=rt.POISON):
        """The refusal, or the bytes written without and with names for what was read."""
        at,why=self.read(raw,fill)
        if why is not None:
            return why
        # Two filled-in fields as the reader left them, at the offsets clearinghouse-fields gives:
        # `znfn` at +0x4e8 and the twelve bytes of the time `lnsgt` at +0x4fc.
        self.left=(self.memory.read(at+0x4e8,8),self.memory.bytes_at(at+0x4fc,12).hex())
        return self.write(at,False),self.write(at,True)


def pack(v,named=True):
    """MessagePack in the shortest form. A struct is a tuple of (name, value)."""
    if v is None:
        return b"\xc0"
    if isinstance(v,float):
        return b"\xcb"+struct.pack(">d",v)
    if isinstance(v,(bool,int,str)):
        return ur.encode(v)
    count=len(v)
    if isinstance(v,list) or (not named and not variant(v)):
        items=v if isinstance(v,list) else [item for _,item in v]
        head=bytes([0x90+count]) if count<16 else b"\xdc"+count.to_bytes(2,"big")
        return head+b"".join(pack(item,named) for item in items)
    head=bytes([0x80+count]) if count<16 else b"\xde"+count.to_bytes(2,"big")
    return head+b"".join(ur.encode(k)+pack(item,named) for k,item in v)


def variant(v):
    """An enum value with content keeps its one name in the form without names."""
    return len(v)==1 and v[0][0] in VARIANTS


VARIANTS=("Main",)
# The model. Each field: (name, value, needed). `needed` is 1 when the reader
# refuses a struct without the field, 0 when it fills the value in, and 2 for
# the name of an enum variant. A struct that is itself filled in can have
# needed fields: they are needed once the struct is given. The values of the needed fields are the
# smallest the reader took; those of the others are what the writer shows.
GUARD=(("err_duration",60.0,1),("first_err_time",None,0),("last_err_time",None,0))
HOUSE=(
    ("meta",(("universe",[],1),("pdi",0,1),("marginTableIdToMarginTable",[],1),("collateralToken",0,1),
             ("collateralTokenName","",1)),1),
    ("user_states",(("user_to_state",[],1),("users_with_positions",[],1),
                    ("check_all_users_for_liquidatables",False,1),("asset_to_oi_szi",[],0),
                    ("open_order_tracker",(("user_to_data",[],1),),0),("ar",[],0)),1),
    ("oracle",(("pxs2",[],1),("err_dur_guard",GUARD,0),
               ("ror",(("ktm",[],1),("utl",[],1),
                       ("roc",(("d",(("m","e",1),("n",0,1),("r",0.05,0)),1),("kto",[],0)),1)),1),
               ("msoe",(("e",[],1),("g",GUARD,1)),0),("lmpe",[],0),("psro",[],0),("pmpo",[],0),("pmep",[],0),
               ("mpcg",[],0)),1),
    ("total_net_deposit",0,1),("total_non_bridge_deposit",0,1),("perform_auto_deleveraging",False,1),
    ("adl_shortfall_remaining",0,1),("bridge2_withdraw_fee",0,1),("daily_exchange_scaled_and_raw_vlms",[],0),
    ("halted_assets",[],1),("override_max_signed_distances_from_oracle",[],1),("max_withdraw_leverage",1,1),
    ("last_set_global_time","2026-12-24T00:00:00",1),("lnsgt","1970-01-01T00:00:00",0),
    ("usdc_ntl_scale",[0.5,0],1),("isolated_external",[],1),("isolated_oracle",[],1),
    ("moh",(("Main",(("asset_to_recent_oi",[],1),("override_max_oi_per_second",[],1),
                     ("reset_recent_oi_bucket_guard",(("last_bucket",0,1),("bucket_millis",1,1)),1),
                     ("assets_at_open_interest_cap",[],1)),2),),1),
    ("znfn",0,0),
)


def tree(spec,full=True):
    """The value of a model struct: every field, or only the needed ones."""
    return tuple((name,tree(v,full) if isinstance(v,tuple) else v) for name,v,needed in spec if full or needed)


def fields(spec,path=()):
    """(path, needed, value in the model) for every field, outer ones first."""
    for name,v,needed in spec:
        yield path+(name,),needed,v
        if isinstance(v,tuple):
            yield from fields(v,path+(name,))


def change(value,path,act):
    """`value` with `act` applied to the list of pairs of the struct that holds `path[-1]`."""
    if len(path)==1:
        return tuple(act(list(value)))
    return tuple((name,change(v,path[1:],act) if name==path[0] else v) for name,v in value)


def without(value,path):
    return change(value,path,lambda pairs: [pair for pair in pairs if pair[0]!=path[-1]])


def twice(value,path):
    return change(value,path,lambda pairs: pairs+[pair for pair in pairs if pair[0]==path[-1]])


def given(value,path,new):
    return change(value,path,lambda pairs: [(name,new if name==path[-1] else v) for name,v in pairs])


def other(v):
    """Another value of the same kind, or None when the model has none."""
    if isinstance(v,bool):
        return not v
    if isinstance(v,int):
        return v+5
    if isinstance(v,float):
        return v/2
    if isinstance(v,str) and "T" in v:
        return "2001-02-03T04:05:06"
    return None


def steps():
    """The needed fields in the model's order, each with the input that precedes it."""
    def walk(spec,path):
        for name,v,needed in spec:
            if not needed:
                continue
            yield path+(name,),needed,(() if isinstance(v,tuple) else v)
            if isinstance(v,tuple):
                yield from walk(v,path+(name,))
    value=()
    for path,needed,v in walk(HOUSE,()):
        yield path,needed,value
        value=change(value,path,lambda pairs: pairs+[(path[-1],v)])
    yield None,None,value


def cases():
    """(group, label, input, expectation): a refusal text, bytes with names, or None when only recorded."""
    full,small=tree(HOUSE),tree(HOUSE,False)
    want=pack(full)
    for path,needed,value in steps():
        if path is None:
            require(value==small,"the steps end at the smallest input")
        elif needed==1:
            yield "ask","/".join(path),pack(value),f"missing field `{path[-1]}`"
    yield "whole","needed fields only",pack(small),want
    yield "whole","every field",want,want
    yield "whole","every field, without names",pack(full,False),want
    yield "whole","needed fields and an unknown name",pack(small+(("zz",[1,None]),)),want
    m=("oracle","ror","roc","d","m")
    yield "whole","needed fields, m as the number 0",pack(given(small,m,0)),want
    yield "whole","every field without names, znfn left off",pack(full[:-1],False),want
    yield "short","m as the number 1",pack(given(small,m,1)),None
    yield "short","m as zz",pack(given(small,m,"zz")),None
    yield "short","without names, 17 elements",pack(full[:-2],False),"invalid length 17, expected struct Clearinghouse with 19 elements"
    yield "short","without names, no elements",b"\x90","invalid length 0, expected struct Clearinghouse with 19 elements"
    for path,needed,v in fields(HOUSE):
        label="/".join(path)
        if needed==2:
            continue
        yield "without",label,pack(without(full,path)),f"missing field `{path[-1]}`" if needed else want
        yield "twice",label,pack(twice(full,path)),f"duplicate field `{path[-1]}`"
        yield "nil",label,pack(given(full,path,None)),want if v is None else None
        new=other(v)
        if new is not None:
            yield "other",label,pack(given(full,path,new)),pack(given(full,path,new))


def target(cpu,keys=rt.KEYS,fill=rt.POISON,strict=True):
    lines,wrong=[],[]
    plain=None
    for group,label,raw,want in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(raw,fill)
        if isinstance(got,str):
            outcome,cell="refused: "+got,"-"
            fits=got==want if want is not None else group=="short" or got.startswith("invalid type: unit value, expected ")
        else:
            outcome,cell="read",got[1].hex()
            fits=got[1]==want if want is not None else group=="short"
            if group=="whole":
                # One form without names for all four inputs, and it is the model's.
                plain=plain or got[0]
                fits=fits and got[0]==plain==pack(tree(HOUSE),False)
                # `znfn` is 0 and `lnsgt` is 1970-01-01 (0xf6401a in chrono's packed form) at midnight.
                fits=fits and cpu.left==(0,"1a40f6000000000000000000")
        if not fits:
            wrong.append(f"{group} {label}: {outcome} {cell[:200]}")
        lines.append("\t".join((group,label,raw.hex(),outcome,cell)))
    if strict:
        require(not wrong,"\n".join(wrong[:40]))
    return lines,wrong


# (address of the changed byte, original, replacement, sample input it was found with). Each is
# the last conditional jump the run on that input shares with the run on `every field`,
# found by comparing the instructions of the two runs; the condition is inverted.
MUTATIONS=[
    (0x1beca57,0x84,0x85,("without","meta")),
    (0x1bee271,0x85,0x84,("without","moh")),
    (0x1bedd0a,0x85,0x84,("without","usdc_ntl_scale")),
    (0x1c3bbb7,0x75,0x74,("without","meta/pdi")),
    (0x1a89529,0x85,0x84,("without","oracle/ror/roc/d/n")),
    (0x17edfec,0x84,0x85,("without","moh/Main/reset_recent_oi_bucket_guard/bucket_millis")),
    # The 1 of `cmp dword [rsp+0x40],1` before the `je` at 0x1bec31b.
    (0x1bec31a,0x01,0x02,("twice","znfn")),
]
SAMPLE=(("whole","needed fields only"),("whole","every field"))+tuple(key for _,_,_,key in MUTATIONS)


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    cpu=House(image,patches)
    inputs={(group,label):raw for group,label,raw,_ in cases()}
    out=[]
    for key in SAMPLE:
        cpu.begin()
        cpu.hasher=keys
        try:
            got=cpu.trip(inputs[key],fill)
            out.append(got if isinstance(got,str) else got[1].hex())
        except AttributeError:
            out.append("stopped: call of a function outside the listed ones")
        except ro.STOPS as stop:
            out.append("stopped: "+" ".join(str(stop).split())[:80])
    return out


def controls(image):
    before=sample(image)
    require(not any(v.startswith("stopped") for v in before),"sample runs")
    require(sample(image,keys=rt.OTHER_KEYS)==before,"other hasher keys")
    require(sample(image,fill=0)==before,"other fill of the record")
    records=[]
    for pc,old,new,key in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        after=sample(image,{pc:new})
        at=SAMPLE.index(key)
        changed=[f"{group} {label}" for (group,label),a,b in zip(SAMPLE,before,after) if a!=b]
        require(changed,f"mutation {pc:#x}: same")
        shown=after[at] if len(after[at])<90 else "read"
        records.append(dict(at=hex(pc),function=hex(tuple(image.fde(pc))[0]),original=old,replacement=new,
                            found_with=" ".join(key),then=shown,changed=changed))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    require(image.exact_fde(READER[0])==READER,"reader")
    require(tuple(image.fde(WRITER))[0]==WRITER,"writer")
    for entry,end in CALLEES.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
    cpu=House(image)
    lines,_=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
    rows=[v.split("\t") for v in lines]
    groups=("ask","whole","short","without","twice","nil","other")
    tally={g:dict(read=sum(v[0]==g and v[3]=="read" for v in rows),refused=sum(v[0]==g and v[3]!="read" for v in rows))
           for g in groups}
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],writer=hex(WRITER),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                inputs=len(lines),outcomes=tally,vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image))
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text_)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text_==RECORDS.read_text(),"record drift")
    print(f"node #115 {TARGET}")
    print(f"reader {READER[0]:#x}..{READER[1]:#x}, writer {WRITER:#x}, {len(CALLEES)} more functions entered "
          f"({result['callee_bytes']} bytes)")
    all_=list(fields(HOUSE))
    print(f"model: {len(all_)} fields, {sum(n==1 for _,n,_ in all_)} needed, {sum(n==0 for _,n,_ in all_)} filled in, "
          f"{sum(n==2 for _,n,_ in all_)} variant name")
    print(f"{len(rows)} inputs, each as the model says")
    for g in groups:
        print(f"{g}: {tally[g]['read']} read, {tally[g]['refused']} refused")
    print("asked for, in this order:")
    for v in rows:
        if v[0]=="ask":
            print(f"  {v[1]}")
    whole=[v for v in rows if v[0]=="whole"][0]
    print(f"needed fields only: {len(bytes.fromhex(whole[2]))} bytes in, {len(bytes.fromhex(whole[4]))} bytes out with names")
    print("filled in: "+", ".join("/".join(path)+"="+json.dumps(v if not isinstance(v,tuple) else "(struct)", sort_keys=True)
                                   for path,n,v in all_ if n==0))
    for v in rows:
        if v[0]=="short":
            print(f"{v[1]}: {v[3] if v[3]!='read' else 'read, written as '+('the full form' if v[4]==whole[4] else 'another form')}")
    print("a nil is refused with:")
    for why in sorted({v[3] for v in rows if v[0]=="nil" and v[3]!="read"}):
        print(f"  {why.split('expected ')[1]}: "+", ".join(v[1] for v in rows if v[0]=="nil" and v[3]==why))
    print("a nil is read: "+", ".join(v[1] for v in rows if v[0]=="nil" and v[3]=="read"))
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} in {row['function']}, found with `{row['found_with']}`: that input then gives: {row['then']}; "
              f"changed: {'; '.join(row['changed'])}")
    print("ok")


if __name__=="__main__":
    main()
