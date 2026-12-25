"""RE-007 #3916. One entry in each list and map of `Clearinghouse`, and the variant `Hip3`, through node #115's reader and writer.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import pathlib
import importlib.util
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


cd=load("clearinghouse_defaults","RE-007-i3916-clearinghouse-defaults-115")
rt,ro,p,require,digest,blob=cd.rt,cd.ro,cd.p,cd.require,cd.digest,cd.blob
x=cd.x
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cd.TARGET,"node #115")
READER,WRITER=cd.READER,cd.WRITER
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
# Functions entered on these inputs that the earlier packets do not list, with their ends.
CALLEES={
    0x14b6e30:0x14b7233,0x14bae70:0x14bb1d4,0x14fd370:0x14fd3d4,0x15009a0:0x15009d3,0x155d660:0x155d6d2,
    0x17b2390:0x17b25a6,0x17b2c60:0x17b2e79,0x17b41d0:0x17b449e,0x17b9510:0x17b970d,0x17bb950:0x17bbb78,
    0x17bc6c0:0x17bc7e9,0x17bf880:0x17bfc70,0x17c7090:0x17c739e,0x17ddb40:0x17ded17,0x1881e90:0x1881f5d,
    0x18831e0:0x18832ad,0x1891910:0x189193b,0x189d9a0:0x189daff,0x18a50c0:0x18a50fe,0x18b0dc0:0x18b1558,
    0x18c3ee0:0x18c45c9,0x18c7030:0x18c7947,0x18ca3e0:0x18caeef,0x18cee20:0x18d0249,0x18feb70:0x18ff259,
    0x1907230:0x1907b42,0x1961ad0:0x196252d,0x1963dd0:0x1965466,0x19731a0:0x19739b9,0x19dd630:0x19deee2,
    0x1a02170:0x1a03587,0x1a03590:0x1a03feb,0x1a05030:0x1a06acd,0x1a13720:0x1a140a0,0x1a5f040:0x1a60c86,
    0x1a7bd70:0x1a7d979,0x1af49d0:0x1af7887,0x1b525f0:0x1b52de0,0x1b56d40:0x1b57559,0x1b71080:0x1b72e24,
    0x1b72e30:0x1b7373b,0x1b82e10:0x1b838cf,0x1b838d0:0x1b84279,0x1b86e00:0x1b87717,0x1b8ab80:0x1b8b269,
    0x1b8e500:0x1b8f06c,0x1b9d5a0:0x1b9e1e3,0x1ba5c50:0x1ba664d,0x1c31270:0x1c34292,0x1c3d1f0:0x1c3d8d9,
    0x22a4b10:0x22a4bf8,0x22a5090:0x22a5176,0x22a9af0:0x22a9be2,0x22abb70:0x22abc52,0x23289d0:0x2328a84,
    0x24ceff0:0x24cf168,0x24d83f0:0x24d853e,0x24fffc0:0x2500238,0x25d3e10:0x25d3e50,0x25e1c50:0x25e1c61,
    0x268baa0:0x268bcf4,0x26dbd40:0x26dbe2c,0x274a290:0x274a2f5,0x274f2a0:0x274f2f5,0x27f55b0:0x27f5802,
    0x281b430:0x281b7d7,0x2868990:0x2868a20,0x2b81660:0x2b81719,0x2b94b40:0x2b94c98,0x2b955c0:0x2b95670,
    0x2bc3310:0x2bc3321,0x2d17770:0x2d17781,0x2d3b990:0x2d3b9a1,0x2da2f60:0x2da3147,0x2da5cc0:0x2da5e85,
    0x2eabed0:0x2eabf6c,0x33dfe60:0x33e011b,0x33e4970:0x33e4c3b,0x33e6d50:0x33e700b,0x33e9ab0:0x33e9d6b,
    0x33eab20:0x33eaddb,0x33ec6c0:0x33ec97b,0x33f03f0:0x33f06b8,0x33f7df0:0x33f80b9,0x33fb530:0x33fb7f8,
    0x341a9e0:0x341acab,0x341af70:0x341b238,0x341c850:0x341cb1b,0x344b070:0x344b33d,0x3462710:0x34629d3,
    0x346a230:0x346a4f8,0x346f930:0x346fbfb,0x3495600:0x34958bb,0x34985e0:0x349889b,0x3671210:0x36714a3,
    0x3672db0:0x3673152,0x37c0740:0x37c088b,0x37da130:0x37da1a4,0x37da330:0x37da3a4,0x37db0a0:0x37db11b,
    0x37db760:0x37db7c9,0x37dc120:0x37dc19b,0x37dd750:0x37dd7cb,0x37de900:0x37de969,0x37def20:0x37def89,
    0x37df430:0x37df499,0x37dfb50:0x37dfbcb,0x37e04b0:0x37e0519,0x37e05a0:0x37e0609,0x37e1430:0x37e1499,
    0x37e1860:0x37e18d3,0x37e21f0:0x37e2260,0x37e2670:0x37e26e4,0x37e2fc0:0x37e3035,0x3896d80:0x3896ebb,
    0x38b60e0:0x38b65cf,0x38b81c0:0x38b846b,0x38db600:0x38db619,0x38db860:0x38db879,0x3bf09c0:0x3bf0e78,
    0x3c41210:0x3c41434,0x3c6f250:0x3c6f32a,0x3cc5bd0:0x3cc5cf6,0x3d70fd0:0x3d71414,0x3d9a120:0x3d9a219,
    0x3db1790:0x3db1954,0x4143450:0x414379c,0x4159110:0x415944f,0x4177540:0x417785f,0x419cb90:0x419cd16,
    0x41ba780:0x41ba8b8,0x41bb550:0x41bb688,0x41bd660:0x41bd8a3,0x41be470:0x41be5a8,0x41be5b0:0x41be7f3,
    0x41bf660:0x41bf798,0x41c0c40:0x41c0e83,0x41c2790:0x41c29d3,0x41c31a0:0x41c33ef,0x41c4830:0x41c4970,
    0x41c4bc0:0x41c4de4,0x41cfe80:0x41cffaa,0x41d03d0:0x41d0580,0x41d06f0:0x41d082f,0x41d1d00:0x41d1e22,
    0x4207a30:0x4207b9c,0x4208860:0x4208cf7,0x43e20f0:0x43e2164,0x449dbc0:0x449dfd9,0x449e700:0x449ea8e,
    0x449ef90:0x449f3a5,0x44a5a70:0x44a5d9d,0x44dc350:0x44dc369,0x44f7950:0x44f7aef,0x44f8ed0:0x44f8f95,
    0x44fbf10:0x44fc00c,0x4509520:0x4509678,0x4565590:0x45656fa,0x458a390:0x458a728,
    # entered on the inputs for the hidden fields
    0x17b0c50:0x17b0ce0,0x22a4c00:0x22a4cd9,0x4199bd0:0x4199c41,0x4308c80:0x4308db3,0x4309810:0x430991b,
    0x433db50:0x433dc39,
    0x189e660:0x189e6fd,0x193bac0:0x193d04f,0x19c7450:0x19c7dd1,0x1c27300:0x1c28a5c,0x2a61f30:0x2a61faa,
    0x2a8dff0:0x2a8e009,0x33e4ec0:0x33e5187,0x3d236a0:0x3d2382f,0x3d24380:0x3d2453a,0x41277b0:0x4127857,
    0x43167b0:0x431682a,0x4351400:0x4351419,0x449fdd0:0x44a025f,0x453b410:0x453baa3,0x453e320:0x453ea23,
    # entered on the two sequenced maps of Hip3
    0x17b9710:0x17b9929,0x18e3840:0x18e4b2f,0x1b2dc10:0x1b2e64b,0x1bcd1a0:0x1bcd889,0x1bd2d00:0x1bd3681,
    0x1c1a260:0x1c1ae8e,0x1c369b0:0x1c37f93,0x26ef3f0:0x26ef7a3,0x26f3be0:0x26f3fbf,0x28685e0:0x2868657,
    0x2b52250:0x2b52616,0x2b55a50:0x2b55e99,0x2b6cd20:0x2b6cea6,0x2b6e080:0x2b6e1fe,0x2d114a0:0x2d11628,
    0x3441500:0x34418b0,0x344b340:0x344b60b,0x3805b80:0x3805bfd,0x3c40d80:0x3c40f8b,0x4128630:0x4128687,
    0x4129010:0x4129067,0x414adb0:0x414b0b9,0x4170660:0x4170969,0x41bdb00:0x41bdc38,0x41bef00:0x41bf143,
    0x433d0c0:0x433d21e,0x44a1660:0x44a1a28,
}
# Relocation slots read on these inputs that the earlier packets do not list.
SLOTS=(
    0x641f070,
    0x63fbdb8,0x646abe8,0x646ad68,0x646b528,0x646b6e8,0x646bc68,0x646bce8,0x646bf28,0x646c328,
    0x646c348,0x646c388,0x646c688,0x646c6e8,0x646c7a8,0x646c948,0x646d0c8,0x646d1a8,0x646d448,
    0x6488bb8,0x64dfea8,0x64dff00,0x64e0920,0x64e26a0,0x64e2908,0x64e2938,0x64e2b98,0x64e2f30,
    0x64e3578,0x64e3620,0x64e3958,0x64e3a00,0x64e4000,0x64e4030,0x64e43e8,0x64e4490,0x64e4498,
    0x64e44c0,0x64e4510,0x64e45b0,0x64e4610,0x64e4ce8,0x64e6128,0x64e6548,0x64e6630,0x64e66d8,
    0x641ced0,0x641cf00,0x641cf10,0x641d0a0,0x641d320,0x641d3a0,0x641edb0,0x641ef30,0x641efe0,
    0x641f050,0x641f100,0x641f280,0x641f2c0,0x641f2d0,0x641f360,0x641f440,0x641f450,0x641f460,
    0x641f4c0,0x641f800,
    0x641f4a0,0x6446188,0x6485a40,0x64e4ae0,
    0x641d030,0x641d130,0x646c748,0x64e47d0,0x64e4a98)


# Two more reads of the thread-local hasher keys, in the readers of the two sequenced maps of
# `Hip3`. As in user-states-round-trip: site -> (bytes of the instructions, form, next instruction).
# Form 1 is the one of that packet (`movups xmm1,fs:[r12]; inc qword fs:[r12]`); form 2 is
# `mov rbp,fs:[r12]; mov r13,fs:[r12+8]; lea rax,[rbp+1]; mov fs:[r12],rax`.
TLS={
    0x2b55a81:("6441807c2410000f844403000064410f100c246449ff0424",1,0x2b55a99),
    0x2b52283:("6441807c2410000f84c502000064498b2c24644d8b6c2408488d45016449890424",2,0x2b522a4)}


class Elements(cd.House):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        for site,(raw,form,after) in TLS.items():
            require(blob(image,site,len(raw)//2).hex()==raw,f"thread-local site {site:#x}")
            row=x.Insn(site,after-site,"keys" if form==1 else "keys2")
            row.data=1
            self.cache[site]=row

    def step(self,row):
        if row.op=="keys2":
            # Model: the keys are taken as set, loaded into rbp and r13, and the first one counted up.
            k0,k1=self.hasher
            self.regs[x.RBP],self.regs[x.R13]=k0,k1
            self.regs[x.RAX]=(k0+1)&rt.M64
            self.hasher=((k0+1)&rt.M64,k1)
            self.unsupported_flags.update(("cf","of","zf","sf","pf"))
            return row.next
        return super().step(row)


# The model. A struct is a tuple of (name, value, needed) as in
# clearinghouse-defaults: 1 needed, 0 filled in, 2 the name of an enum
# variant. A list is a list; an entry of a map is a list of two.
WHO="0x"+"11"*20
TIME="2026-12-24T00:00:00"
BUCKET=(("last_bucket",0,1),("bucket_millis",1,1))
EMA=(("num",0.5,1),("denom",0.5,1),("decay_duration",0.5,1),("last_sample_time",None,0),("n_samples",0,1))
KEY=(("s","usdtUsdcPx",2),)
PX=(("p",1,1),("d",1,1))
GUARD=(("err_duration",0.5,1),("first_err_time",None,0),("last_err_time",None,0))
ELEMENTS=(
    (("meta","universe"),(("szDecimals",0,1),("name","",1),("marginTableId",1,1),("marginMode","normal",0))),
    (("meta","marginTableIdToMarginTable"),[1,(("description","",1),("margin_tiers",[],1),("collateral_token",0,0))]),
    (("user_states","user_to_state"),[WHO,()]),
    (("user_states","users_with_positions"),WHO),
    (("user_states","asset_to_oi_szi"),[0,7]),
    (("user_states","open_order_tracker","user_to_data"),[WHO,()]),
    (("user_states","ar"),WHO),
    (("oracle","pxs2"),[PX,PX,PX]),
    (("oracle","ror","ktm"),[KEY,(("v",[],1),("m",None,0),("b",BUCKET,1))]),
    (("oracle","ror","utl"),[WHO,TIME]),
    (("oracle","ror","roc","kto"),[KEY,(("m",None,0),("n",None,0),("r",None,0))]),
    (("oracle","msoe","e"),[0,EMA]),
    (("oracle","lmpe"),[0,EMA]),
    (("oracle","psro"),[0,1]),
    (("oracle","pmpo"),[0,1]),
    (("oracle","pmep"),[0,1]),
    (("oracle","mpcg"),[KEY,GUARD]),
    (("daily_exchange_scaled_and_raw_vlms",),["2026-12-24",()]),
    (("halted_assets",),0),
    (("override_max_signed_distances_from_oracle",),[0,0.5]),
    (("isolated_external",),[0,0.5]),
    (("isolated_oracle",),[0,0.5]),
    (("moh","Main","asset_to_recent_oi"),[0,7]),
    (("moh","Main","override_max_oi_per_second"),[0,7]),
    (("moh","Main","assets_at_open_interest_cap"),0),
)
HIP3=(("Hip3",(
    ("limits",(("total_oi_cap2",0,1),("oi_sz_cap_per_perp",0,1),("max_transfer_ntl2",0,1),
               ("max_under_initial_margin_transfer_ntl2",0,1),("daily_px_range",1,1),
               ("max_n_users_with_positions",0,1)),1),
    ("schema",(("name","",1),("full_name","",1),("deployer",WHO,1),("oracle_updater",None,0),
               ("fee_recipient",None,0),("asset_to_oi_cap",[],0),("sub_deployers",[],0)),1),
    ("state",(("last_settlement_time",TIME,1),("deploy_time","1970-01-01T00:00:00",0),
              ("n_reserve_deployments_used",0,0),("disabled_state","Na",0),("m",False,0)),1)),2),)
# `OraclePx` has a third field, the time `u`, first in the form without names. The writer
# leaves it out when it is 1970-01-01T00:00:00, in both forms; the reader then refuses the
# two-element form without names.
PXS=("oracle","pxs2")
NO_PLAIN={PXS:"invalid type: integer `1`, expected a formatted date and time string"}
EPOCH="1970-01-01T00:00:00"


def prices():
    """Inputs on `OraclePx`: (label, entry of pxs2, expected entry with names or refusal, form without names read again)."""
    timed=(("u",TIME),("p",1),("d",2))
    bare=(("p",1),("d",2))
    yield "u given",timed,timed,True
    yield "u given last",(("p",1),("d",2),("u",TIME)),timed,True
    yield "u given as the default",(("u",EPOCH),("p",1),("d",2)),bare,False
    yield "px for p",(("px",1),("d",2)),bare,False
    yield "p and px",(("p",1),("px",1),("d",2)),"duplicate field `p`",None
    yield "without names: u, p, d",[TIME,1,2],timed,True
    yield "without names: default u, p, d",[EPOCH,1,2],bare,False
    yield "without names: u, p",[TIME,1],"invalid length 2, expected struct OraclePx with 3 elements",None
    yield "without names: p, d",[1,2],NO_PLAIN[PXS],None


def render(spec,full=True,edit=None,path=()):
    """The value of a model item. `edit` is (path of a struct field, "without" | "twice" | "nil")."""
    if isinstance(spec,list):
        return [render(item,full,edit,path+(i,)) for i,item in enumerate(spec)]
    if not isinstance(spec,tuple):
        return spec
    pairs=[]
    for name,v,needed in spec:
        here=path+(name,)
        act=edit[1] if edit and edit[0]==here else None
        if act=="without" or not (full or needed):
            continue
        value=None if act=="nil" else render(v,full,edit,here)
        pairs.append((name,value))
        if act=="twice":
            pairs.append((name,value))
    return tuple(pairs)


def fields(spec,path=()):
    """(path, needed) of every struct field in a model item."""
    if isinstance(spec,list):
        for i,item in enumerate(spec):
            yield from fields(item,path+(i,))
    elif isinstance(spec,tuple):
        for name,v,needed in spec:
            yield path+(name,),needed
            yield from fields(v,path+(name,))


BASE=cd.tree(cd.HOUSE)


def placed(path,value):
    """The full `Clearinghouse` of clearinghouse-defaults with `value` at `path`, added when the name is not there."""
    def act(pairs):
        if any(name==path[-1] for name,_ in pairs):
            return [(name,value if name==path[-1] else v) for name,v in pairs]
        return pairs+[(path[-1],value)]
    return cd.change(BASE,path,act)


def at(value,path):
    for key in path:
        value=value[key] if isinstance(key,int) else dict(value)[key]
    return value


def put(value,path,new):
    """`value` with the item at `path` (names and list indexes) replaced."""
    if not path:
        return new
    if isinstance(value,list):
        out=list(value)
        out[path[0]]=put(out[path[0]],path[1:],new)
        return out
    return tuple((k,put(v,path[1:],new) if k==path[0] else v) for k,v in value)


# Fields the reader fills in and the writer leaves out at their default. The round trip
# with names does not show them; the reader's own count of a struct's elements does.
HIDDEN={"struct ReferenceOracle":("pxdg",),"struct ReferenceOracleConfig":("k","c"),
        "struct ReferenceOracleConfigChange":("k","c"),"struct OraclePx":("u",),
        "struct variant MainOrHip3::Hip3":("hip3_backstop_liquidator_state","ss","df")}
# Every struct of the two models: (label, where its value sits, the reader's name for it, fields in the model).
ROC=("oracle","ror","roc")


def structs():
    def walk(spec,path):
        for name,v,needed in spec:
            if isinstance(v,tuple):
                if needed==2 or not (len(v)==1 and v[0][2]==2):
                    yield path+(name,),len(v)
                yield from walk(v,path+(name,))
    def inner(spec,path=()):
        if isinstance(spec,list):
            for i,item in enumerate(spec):
                yield from inner(item,path+(i,))
        elif isinstance(spec,tuple):
            if not (len(spec)==1 and spec[0][2]==2):
                yield path,len(spec)
            for name,v,needed in spec:
                yield from inner(v,path+(name,))
    yield "Clearinghouse",cd.pack([]),len(cd.HOUSE)
    for path,count in walk(cd.HOUSE,()):
        yield "/".join(path),cd.pack(cd.given(BASE,path,[])),count
    for path,spec in ELEMENTS+((("moh",),HIP3),):
        wrap=(lambda v: v) if path==("moh",) else (lambda v: [v])
        for sub,count in inner(spec):
            label="/".join(path)+" entry"+"".join(f"/{k}" for k in sub)
            yield label,cd.pack(placed(path,wrap(put(render(spec),sub,[])))),count


# The reader's name for each struct, in the order of structs().
NAMES=("struct Clearinghouse","struct PerpMeta","struct UserStates","struct OpenOrderTracker","struct Oracle","struct ErrDurGuard",
       "struct ReferenceOracle","struct ReferenceOracleConfigs","struct ReferenceOracleConfig",
       "struct MidToSpotOracleEmaTracker","struct ErrDurGuard","struct variant MainOrHip3::Main","struct BucketGuard",
       "struct PerpAssetInfo","struct MarginTableSerde",None,None,"struct OraclePx","struct OraclePx","struct OraclePx",
       "struct MedianStreamTracker","struct BucketGuard","struct ReferenceOracleConfigChange","struct DeterministicEma",
       "struct DeterministicEma","struct ErrDurGuard",None,"struct variant MainOrHip3::Hip3","struct Hip3Limits",
       "struct Hip3Schema","struct Hip3State")


def hidden():
    """Inputs on the hidden fields: (label, input, expected bytes with names, and what the writer's
    form without names reads back as when that is not the same: None, or the bytes with names)."""
    base=cd.pack(BASE)
    d=ROC+("d",)
    config=lambda *more: cd.pack(cd.change(BASE,d+("__",),lambda pairs: pairs+list(more)))
    # Without names the order is m, n, r, k, c, and a false one is left out: `c` alone lands on `k`.
    yield "ReferenceOracleConfig k true",config(("k",True)),config(("k",True)),None
    yield "ReferenceOracleConfig c true",config(("c",True)),config(("c",True)),config(("k",True))
    yield "ReferenceOracleConfig c and k true",config(("c",True),("k",True)),config(("k",True),("c",True)),None
    for name in ("c","k"):
        yield f"ReferenceOracleConfig {name} false",config((name,False)),base,None
    change=render(dict(ELEMENTS)[ROC+("kto",)])
    entry=lambda *more: cd.pack(placed(ROC+("kto",),[[change[0],change[1]+more]]))
    for value in (True,False):
        word=str(value).lower()
        yield f"ReferenceOracleConfigChange k {word}",entry(("k",value)),entry(("k",value)),None
        yield f"ReferenceOracleConfigChange c {word}",entry(("c",value)),entry(("c",value)),entry(("k",value))
    yield ("ReferenceOracleConfigChange c true and k false",entry(("c",True),("k",False)),
           entry(("k",False),("c",True)),None)
    for name in ("c","k"):
        yield f"ReferenceOracleConfigChange {name} nil",entry((name,None)),entry(),None
    yield "ReferenceOracle pxdg empty",cd.pack(placed(("oracle","ror","pxdg"),[])),base,None
    entry=lambda full: [render(KEY),render(GUARD,full)]
    yield ("ReferenceOracle pxdg with an entry",cd.pack(placed(("oracle","ror","pxdg"),[entry(False)])),
           cd.pack(placed(("oracle","ror","pxdg"),[entry(True)])),None)
    # `Hip3`: the fourth element without names is `hip3_backstop_liquidator_state`, the fifth `ss`.
    body=render(HIP3)[0][1]
    hip3=lambda *more: cd.pack(placed(("moh",),(("Hip3",body+more),)))
    backstop="hip3_backstop_liquidator_state"
    yield ("Hip3 ss empty",hip3(("ss",())),hip3(("ss",())),
           "invalid length 0, expected struct Hip3BackstopLiquidatorState with 1 element")
    yield "Hip3 ss nil",hip3(("ss",None)),hip3(),None
    yield "Hip3 ss twice",hip3(("ss",()),("ss",())),"duplicate field `ss`",None
    yield (f"Hip3 {backstop} nil",hip3((backstop,None)),
           "invalid type: unit value, expected struct Hip3BackstopLiquidatorState",None)
    yield "Hip3 df as a map",hip3(("df",())),"invalid type: map, expected a sequenced map",None
    # The two sequenced maps with content.
    other="0x"+"22"*20
    deposits=lambda *rows: hip3((backstop,(("user_to_deposit",[list(row) for row in rows]),)))
    yield "Hip3 backstop with an entry",deposits((WHO,5)),deposits((WHO,5)),None
    yield "Hip3 backstop, the deposit as a list",deposits((WHO,[5])),deposits((WHO,5)),None
    yield "Hip3 backstop with two entries",deposits((WHO,5),(other,6)),deposits((WHO,5),(other,6)),None
    yield "Hip3 backstop, the two the other way",deposits((other,6),(WHO,5)),deposits((other,6),(WHO,5)),None
    yield "Hip3 backstop, one user twice",deposits((WHO,5),(WHO,6)),"duplicate key",None
    yield "Hip3 backstop, the deposit nil",deposits((WHO,None)),"invalid type: unit value, expected u64 for NtlPriv",None
    fee=lambda *more: hip3(("df",[[0,((("df",(("fs",0.5),("gm","enabled"))),)+more)]]))
    lost="invalid type: integer `0`, expected a tuple of size 2"
    yield "Hip3 df with an entry",fee(),fee(("lct",None)),lost
    yield "Hip3 df with an entry, lct given",fee(("lct",TIME)),fee(("lct",TIME)),lost
    yield "Hip3 df, gm as the number 0",hip3(("df",[[0,(("df",(("fs",0.5),("gm",0))),)]])),fee(("lct",None)),lost
    yield ("Hip3 df, the entry empty",hip3(("df",[[0,[]]])),
           "invalid length 0, expected struct Hip3DeployerFeeState with 2 elements",None)
    yield ("Hip3 df, the fee empty",hip3(("df",[[0,(("df",[]),)]])),
           "invalid length 0, expected struct Hip3DeployerFee with 2 elements",None)


def cases():
    """(group, label, input, expectation, where): bytes with names, a refusal text, or None when only recorded."""
    items=[("/".join(path),path,spec,lambda v: [v]) for path,spec in ELEMENTS]
    items.append(("moh",("moh",),HIP3,lambda v: v))
    for label,path,spec,wrap in items:
        whole=cd.pack(placed(path,wrap(render(spec))))
        yield "entry",label+": every field",whole,whole,path
        yield "entry",label+": needed fields only",cd.pack(placed(path,wrap(render(spec,False)))),whole,path
        for field,needed in fields(spec):
            if needed==2:
                continue
            name="/".join(str(v) for v in field)
            edited=lambda act: cd.pack(placed(path,wrap(render(spec,True,(field,act)))))
            yield "without",f"{label}: {name}",edited("without"),f"missing field `{field[-1]}`" if needed else whole,path
            yield "twice",f"{label}: {name}",edited("twice"),f"duplicate field `{field[-1]}`",path
        if label!="moh":
            yield "nil",label,cd.pack(placed(path,[None])),None,path
    listed=list(structs())
    require(len(listed)==len(NAMES),"one name per struct")
    for (label,raw,count),name in zip(listed,NAMES):
        if name is None:
            # A struct that takes an empty list gives no count.
            yield "count",label,raw,None,False
        else:
            total=count+len(HIDDEN.get(name,()))
            yield "count",label,raw,f"{name} with {total} element"+("s" if total!=1 else ""),False
    for label,raw,want,plain in hidden():
        yield "hidden",label,raw,want,plain
    for label,entry,want,plain in prices():
        if not isinstance(want,str):
            want=cd.pack(placed(PXS,[[want]*3]))
        yield "price",label,cd.pack(placed(PXS,[[entry]*3])),want,(PXS if plain is False else None)


def target(cpu,keys=rt.KEYS,fill=rt.POISON,strict=True):
    lines,wrong=[],[]
    for group,label,raw,want,path in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(raw,fill)
        note="-"
        if isinstance(got,str):
            outcome,cell="refused: "+got,"-"
            fits=got==want if want is not None else True
            if group=="count":
                # The count is what is compared; the reader's length before it is 0 or 1.
                fits=want is not None and got.startswith("invalid length ") and got.split("expected ",1)[1]==want
        else:
            outcome,cell="read",got[1].hex()
            fits=got[1]==want if group!="count" else want is None
            if group in ("entry","price","hidden"):
                # What the writer gave is read again, with names and without.
                cpu.begin()
                cpu.hasher=keys
                again=cpu.trip(got[1],fill)
                cpu.begin()
                cpu.hasher=keys
                plain=cpu.trip(got[0],fill)
                if group=="hidden" and isinstance(path,str):
                    fits=fits and again==got and plain==path
                    note="without names: refused: "+path
                elif group=="hidden" and path is not None:
                    # Read, but as another value: `path` holds the bytes with names it comes back as.
                    fits=fits and again==got and not isinstance(plain,str) and plain[1]==path!=got[1]
                    note="without names: read as another value"
                    # The form without names differs from the one of the value it is read as in nothing.
                    cpu.begin()
                    cpu.hasher=keys
                    other=cpu.trip(path,fill)
                    fits=fits and other[0]==got[0]
                else:
                    fits=fits and again==got and (plain==NO_PLAIN[path] if path in NO_PLAIN else plain==got)
                    require(isinstance(plain,str) or plain==got or not fits,"a third outcome")
                    note="without names: "+("read again" if plain==got else "refused: "+str(plain)[:120])
        if not fits:
            wrong.append(f"{group} {label}: {outcome} {cell[:160]} {note}")
        lines.append("\t".join((group,label,raw.hex(),outcome,cell,note)))
    if strict:
        require(not wrong,"\n".join(wrong[:40]))
    return lines,wrong


# (address of the changed byte, original, replacement, what the instruction is, sample input it was found with).
# Each site is the last conditional jump the run on that input shares with a run that ends
# otherwise, found by comparing the instructions of the two runs and then read.
MUTATIONS=[
    (0x38b8237,0x75,0x74,"writer 0x38b81c0: `test bpl,bpl; jne` after comparing the time with 0xf6401a, 0, 0: leave `u` out",
     ("price","u given")),
    (0x1a02739,0x85,0x84,"reader 0x1a02170: `cmp byte [rdi],0x70; jne`: a one-byte name is `p`",("price","p and px")),
    (0x1a02acb,0x84,0x85,"reader 0x1a02170: `cmp ebp,2; je`: two elements without names",("price","without names: u, p")),
    (0x1a5ff08,0x84,0x85,"reader 0x1a5f040: the jump that parts the run without `szDecimals`",
     ("without","meta/universe: szDecimals")),
    (0x1b7219f,0x84,0x85,"reader 0x1b71080: the jump that parts the run without `daily_px_range`",
     ("without","moh: Hip3/limits/daily_px_range")),
    (0x18cf821,0x85,0x84,"reader 0x18cee20: the jump that parts the run without `b`",("without","oracle/ror/ktm: 1/b")),
]
SAMPLE=(("entry","meta/universe: every field"),("entry","oracle/ror/ktm: every field"),("entry","moh: every field"),
        ("entry","oracle/pxs2: every field"),("price","u given as the default"),("price","px for p"),
        ("price","without names: u, p, d"))+tuple(row[4] for row in MUTATIONS)


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    cpu=Elements(image,patches)
    inputs={(case[0],case[1]):case[2] for case in cases()}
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
    for pc,old,new,note,key in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        after=sample(image,{pc:new})
        at=SAMPLE.index(key)
        changed=[f"{group} {label}" for (group,label),a,b in zip(SAMPLE,before,after) if a!=b]
        require(changed,f"mutation {pc:#x}: same")
        shown=after[at] if len(after[at])<100 else "read"
        records.append(dict(at=hex(pc),original=old,replacement=new,instruction=note,found_with=" ".join(key),
                            then=shown,changed=changed))
    return records


def depends():
    """SHA-256 of every earlier packet's verifier this run loaded. A change in any of them shows
    as record drift. The files under tools/ are maintained and are not pinned."""
    here=Path(__file__).resolve()
    root=here.parents[1]
    out={}
    for module in list(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if not name:
            continue
        path=Path(name).resolve()
        if root in path.parents and path!=here:
            out[path.parent.name]=digest(path.read_bytes())
    return dict(sorted(out.items()))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    require(image.exact_fde(READER[0])==READER,"reader")
    for entry,end in CALLEES.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
    cpu=Elements(image)
    lines,_=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
    rows=[v.split("\t") for v in lines]
    groups=("entry","without","twice","nil","count","hidden","price")
    tally={g:dict(read=sum(v[0]==g and v[3]=="read" for v in rows),refused=sum(v[0]==g and v[3]!="read" for v in rows))
           for g in groups}
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],writer=hex(WRITER),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                inputs=len(lines),outcomes=tally,vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image),depends=depends())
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
    print(f"{len(rows)} inputs, each as the model says")
    for g in groups:
        print(f"{g}: {tally[g]['read']} read, {tally[g]['refused']} refused")
    again=[v for v in rows if v[5]!="-"]
    print(f"{len(again)} written results read again with names: same bytes; without names: "
          f"{sum(v[5].endswith('read again') for v in again)} read again, {sum('refused' in v[5] for v in again)} refused, "
          f"{sum('another value' in v[5] for v in again)} read as another value")
    for v in again:
        if "refused" in v[5] or "another value" in v[5]:
            print(f"  {v[0]} {v[1]}: {v[5]}")
    print("filled in for an entry:")
    for path,spec in ELEMENTS+((("moh",),HIP3),):
        names=["/".join(str(k) for k in f) for f,needed in fields(spec) if needed==0]
        if names:
            print(f"  {'/'.join(path)}: {', '.join(names)}")
    print("a nil entry is refused with:")
    for why in sorted({v[3] for v in rows if v[0]=="nil"}):
        print(f"  {why.split('expected ')[-1]}: "+", ".join(v[1] for v in rows if v[0]=="nil" and v[3]==why))
    print("the reader's count of each struct's elements:")
    for v,(label,raw,count) in zip([v for v in rows if v[0]=="count"],structs()):
        tail=v[3].split("expected ",1)[1] if "expected " in v[3] else "takes an empty list"
        more=HIDDEN.get(tail.split(" with ")[0],())
        print(f"  {v[1]}: {tail}; the writer shows {count}"+(f", hidden {len(more)}: {', '.join(more)}" if more else ""))
    for v in rows:
        if v[0]=="hidden":
            print(f"hidden, {v[1]}: {v[3]}; {v[5]}")
    for v in rows:
        if v[0]=="price":
            print(f"OraclePx, {v[1]}: {v[3]}"+("" if v[5]=="-" else "; "+v[5]))
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['instruction']}; `{row['found_with']}` then gives: {row['then']}; "
              f"changed: {'; '.join(row['changed'])}")
    print("ok")


if __name__=="__main__":
    main()
