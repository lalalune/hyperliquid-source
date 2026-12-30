"""RE-007 #3916. The second copy of node #115's MessagePack reader of `Clearinghouse` (0x4b04cf0): compared with the first (0x1beb080) instruction by instruction, and run on every input of four earlier packets.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


sz=load("clearinghouse_collection_sizes","RE-007-i3916-clearinghouse-collection-sizes-115")
co,el,cd=sz.co,sz.el,sz.cd
rt,ro,p,x,require,digest,blob=sz.rt,sz.ro,sz.p,sz.x,sz.require,sz.digest,sz.blob
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==sz.TARGET,"node #115")
FIRST=co.READER
SECOND=(0x4b04cf0,0x4b0a05b)
RECORDS=HERE/"records.json"
PLT=0x63f0000
# The four earlier packets whose inputs are run: (name, module, columns of a line that are compared).
PACKETS=(("clearinghouse-defaults",cd,None),("clearinghouse-elements",el,None),
         ("clearinghouse-collection-order",co,None),("clearinghouse-collection-sizes",sz,-1))
# Functions entered through the second reader that the earlier packets do not list, with their ends.
CALLEES={
    0x4788360:0x47883f0,0x478a190:0x478a3a9,0x478b870:0x478ba89,0x478ba90:0x478bd5e,0x478ce20:0x478d01d,
    0x478d440:0x478d659,0x4790560:0x4790779,0x4790780:0x4790996,0x4790bd0:0x4790e65,0x4791920:0x4791b48,
    0x4791b50:0x4791c79,0x47948b0:0x4795203,0x4795210:0x47954fc,0x4795890:0x4796263,0x47980c0:0x47983ce,
    0x47983d0:0x4798d23,0x4799e70:0x479a864,0x479a870:0x479b23f,0x479b240:0x479b483,0x479b790:0x479ba5e,
    0x47a8990:0x47a8c90,0x47acc80:0x47ad64f,0x47af4d0:0x47b06a7,0x47b2390:0x47b2cd0,0x47b2fe0:0x47b46e7,
    0x47b46f0:0x47b4ae0,0x47ca760:0x47caa46,0x47cf1a0:0x47cf85a,0x47d2d20:0x47d2d7d,0x47d2d80:0x47d2e04,
    0x484e0a0:0x484e0dc,0x484f230:0x484f30a,0x4852280:0x48522ab,0x4856940:0x4856a0d,0x4857c30:0x4857cfd,
    0x485d600:0x485d66e,0x4866150:0x486617b,0x4871bf0:0x4871d4f,0x4871d50:0x48720af,0x48727c0:0x487285d,
    0x4872860:0x487297e,0x48784c0:0x48787a1,0x4878910:0x4878c6d,0x4879100:0x487913e,0x487bb50:0x487bd70,
    0x487c510:0x487c5ab,0x487d200:0x487d29b,0x488a040:0x488a7d8,0x488d2c0:0x488d35d,0x488de60:0x488defd,
    0x488df00:0x488df86,0x488e910:0x488e996,0x488ee60:0x488ef57,0x488f760:0x488f7e0,0x4890bc0:0x4890c85,
    0x4891b10:0x4891b8a,0x48921e0:0x4892288,0x4892290:0x489232a,0x48985b0:0x4898f31,0x48a1cc0:0x48a23a9,
    0x48b2f20:0x48b3739,0x48c3810:0x48c4f6c,0x48c9fd0:0x48ca7e9,0x48cb080:0x48cba4d,0x48cba50:0x48cc48b,
    0x48d8630:0x48d96f0,0x48e4bc0:0x48e5eaf,0x48e9e60:0x48ea679,0x49097c0:0x490b406,0x491bcb0:0x491d0c7,
    0x49438a0:0x4944221,0x4950c80:0x4951470,0x49545d0:0x4955b5f,0x4956f90:0x49596df,0x4960b10:0x4961491,
    0x4966380:0x4966c8b,0x496c5e0:0x496cdf9,0x4981150:0x4981a67,0x4981a70:0x498228e,0x49899b0:0x498a1c9,
    0x4990780:0x49915d4,0x49a6e70:0x49a7787,0x49b2670:0x49b2e89,0x49bca60:0x49bf917,0x49c1390:0x49c1ba9,
    0x49c3770:0x49c427f,0x49cc590:0x49cda8d,0x49ce8a0:0x49cf0ee,0x49d6db0:0x49d786f,0x49e5ac0:0x49e662c,
    0x49eff30:0x49f1581,0x49fabc0:0x49fb50a,0x49fb510:0x49fd2b4,0x4a27130:0x4a287c6,0x4a30760:0x4a30e49,
    0x4a32240:0x4a32b52,0x4a32b60:0x4a3355d,0x4a34f10:0x4a356c1,0x4a3ad60:0x4a3baba,0x4a3bac0:0x4a3c441,
    0x4a426f0:0x4a44613,0x4a47c50:0x4a48261,0x4a56d00:0x4a576a9,0x4a576b0:0x4a58030,0x4a60810:0x4a60ef9,
    0x4a78610:0x4a78cf9,0x4a88230:0x4a8b64a,0x4a9b140:0x4a9b884,0x4a9e410:0x4a9ec29,0x4a9f5c0:0x4a9fed7,
    0x4aa8180:0x4aa8dae,0x4aac050:0x4aacaab,0x4ab3d90:0x4ab4479,0x4ac5700:0x4ac5f19,0x4ac9920:0x4acb1d2,
    0x4ae7bd0:0x4aeabf2,0x4aeac00:0x4aeb2e9,0x4af3450:0x4af3f52,0x4b03bc0:0x4b042a9,0x4b21510:0x4b24667,
    0x4b24670:0x4b250cd,0x4b2b6c0:0x4b2bed9,0x4b32af0:0x4b33309,0x4b38b30:0x4b39349,0x4b413c0:0x4b42aec,
    0x4b561b0:0x4b57b92,0x4b79c70:0x4b7b70d,0x4b7e420:0x4b7fd03,0x4b8e8f0:0x4b903ba,0x4b92720:0x4b92e09,
    0x4b937a0:0x4b93fb9,0x4b975d0:0x4b97dc0,0x4b99790:0x4b9ad73,0x4bb1840:0x4bb2483,0x4bba260:0x4bbaa79,
    0x4bc1160:0x4bc1979,0x4be2cc0:0x4be571d,0x4bed180:0x4beed89,0x4c05040:0x4c05859,0x4c0e870:0x4c10f0d,
    0x4c17d60:0x4c19189,0x4c49f90:0x4c4a737,0x4ca58a0:0x4ca60b8,0x4ca60c0:0x4ca6acc,0x4cc4aa0:0x4cc52c2,
    0x4cc8d10:0x4cc9370,0x4cca730:0x4ccb0f5,0x4cce790:0x4ccefc4,0x4cec860:0x4cecdff,0x4cf67c0:0x4cf700b,
    0x4d070e0:0x4d07995,0x4d0da00:0x4d0e240,0x4d16ad0:0x4d174a9,0x4d3f800:0x4d3f8b9,0x4d43c10:0x4d43cf6,
    0x4d440f0:0x4d441d8,0x4d441e0:0x4d442d2,0x4d44db0:0x4d44e89,0x4d45640:0x4d45728,0x4d45960:0x4d45a42,
    0x4d57fc0:0x4d581ea,0x4d5a620:0x4d5a7c6,0x4d5b2f0:0x4d5b4c7,0x4d5c0e0:0x4d5c25f,0x4d5d9c0:0x4d5db59,
    0x4d61300:0x4d61488,0x4d6cf80:0x4d6cfce,0x4d6d100:0x4d6d165,0x4d72020:0x4d72075,0x4d7e420:0x4d7e431,
    0x4d7e440:0x4d7e451,0x4d7e570:0x4d7e581,0x4d7e590:0x4d7e5a1,0x4d7e5b0:0x4d7e5c1,0x4dac4b0:0x4dac677,
    0x4dae9b0:0x4daeb6b,0x4daed40:0x4daef05,0x4daf3b0:0x4daf547,0x4db1490:0x4db1677,0x4db4fb0:0x4db5147,
    0x4db5b20:0x4db5cba,0x4db6780:0x4db691a,0x4db7030:0x4db71ca,0x4db71d0:0x4db73ae,0x4db7c90:0x4db7e2e,
    0x4db8ad0:0x4db8c8c,0x4dbb260:0x4dbb41a,0x4dbc3e0:0x4dbc57a,0x4dbd8e0:0x4dbda7a,0x4dbda80:0x4dbdc1a,
    0x4e21320:0x4e2139a,0x4e36ad0:0x4e36ae1,0x4e395c0:0x4e395d9,0x4e4d890:0x4e4d950,0x4e4e7a0:0x4e4e8d2,
    0x4e4eee0:0x4e4efad,0x4e4f680:0x4e4f740,0x4ecead0:0x4ececa7,0x4ed6540:0x4ed6a51,0x4eda2f0:0x4eda77d,
    0x4edde20:0x4ede1d2,0x4ee1e00:0x4ee2142,0x4eea060:0x4eea683,0x4eea690:0x4eeab8d,0x4eeccf0:0x4eed415,
    0x4eefaf0:0x4eeffc2,0x4ef72c0:0x4ef73e0,0x4ef9400:0x4ef949c,0x4efeeb0:0x4efeff5,0x4f0a070:0x4f0a09d,
    0x4ff2810:0x4ff28a0,0x50ba3a0:0x50ba3e0,0x5156200:0x5156377,0x515b930:0x515baa7,0x515bab0:0x515bc31,
    0x515e150:0x515e2c7,0x515f340:0x515f4b7,0x5161980:0x5161b09,0x5164300:0x5164487,0x51647b0:0x5164927,
    0x5167fd0:0x516816a,0x5168170:0x51682f7,0x516af70:0x516b0ec,0x516b7b0:0x516b937,0x516dc80:0x516de4e,
    0x5176260:0x5176371,0x51d3200:0x51d3423,0x51d4920:0x51d4a7f,0x51dc470:0x51dc81a,0x51e1590:0x51e18d2,
    0x5242320:0x52423ab,0x5242510:0x524259b,0x535bee0:0x535bf4e,0x53e4e60:0x53e4f10,0x53e5040:0x53e50b6,
    0x53e5a10:0x53e5a86,0x53e6de0:0x53e6e56,0x53e8250:0x53e832f,0x53ea2c0:0x53ea3ce,0x53ebb10:0x53ebd64,
    0x53ec830:0x53ec931,0x53ed1d0:0x53ed3fa,0x53eeac0:0x53eed3e,0x53eee60:0x53eef3f,0x5469cd0:0x5469e28,
    0x5469f10:0x5469f53,0x546a380:0x546a430,0x549e040:0x549e051,0x5616320:0x5616333,0x5656770:0x56568b6,
    0x56568c0:0x56569b9,0x566e780:0x566e8d4,0x57a6f70:0x57a6f80,0x57affe0:0x57b0149,0x57c91d0:0x57c91e1,
    0x58015b0:0x58016fe,0x58031a0:0x580330a,0x5803cf0:0x5803e37,0x5804140:0x5804287,0x58046d0:0x580481e,
    0x5804970:0x5804ada,0x5806e70:0x5806fbe,0x58081e0:0x580834a,0x5809600:0x580974e,0x580af50:0x580b0c8,
    0x580b510:0x580b657,0x580b7b0:0x580b928,0x5859b30:0x5859da8,0x585c480:0x585c642,0x585d220:0x585d3c2,
    0x586a170:0x586a200,0x58d0410:0x58d0612,0x58d3aa0:0x58d3cf4,0x58d5290:0x58d54d9,0x59685a0:0x596861a,
    0x5991930:0x5991b4a,0x599ad20:0x599affb,0x599f4a0:0x599f77b,0x59a29b0:0x59a2bfe,0x59a32e0:0x59a34c6,
    0x59a4bc0:0x59a4f57,0x59a8670:0x59a8856,0x59b7840:0x59b7a26,0x59b7a30:0x59b7d6c,0x59b9780:0x59b9966,
    0x59bc480:0x59bc69b,0x59bdc30:0x59bde5f,0x59c0d50:0x59c1116,0x59c6a70:0x59c6c56,0x59ca230:0x59ca431,
    0x59cd530:0x59cd7c9,0x59ceea0:0x59cefa0,0x59d10d0:0x59d11c0,0x59fdca0:0x59fdd17,0x59fdec0:0x59fdf50,
    0x5a02000:0x5a02011,0x5ad1b40:0x5ad1ca6,0x5ad2ce0:0x5ad2e59,0x5ad3730:0x5ad38b3,0x5ad43a0:0x5ad4506,
    0x5ad5710:0x5ad58b1,0x5ad6780:0x5ad68e6,0x5ad6aa0:0x5ad6c23,0x5ada530:0x5ada6d1,0x5add6f0:0x5add873,
    0x5add880:0x5add9f9,0x5ae8f50:0x5ae90ab,0x5ae9d60:0x5aea0ec,0x5aeb640:0x5aeb651,0x5aed070:0x5aed081,
    0x5b4b4d0:0x5b4b574,0x5b4c080:0x5b4c0c2,0x5b4c610:0x5b4c6c4,0x5b4ce30:0x5b4cea7,0x5b4e110:0x5b4e214,
}
SLOTS=(
    0x64978f0,0x6497910,0x6497938,0x6497968,0x6497978,0x6497a88,0x6497af8,0x6497b88,0x6497d78,
    0x6497dd8,0x64997d8,0x6499938,0x64999d8,0x6499a48,0x6499a78,0x6499ae8,0x6499b08,0x6499c88,
    0x6499cc8,0x6499cd8,0x6499d58,0x6499e38,0x6499e48,0x6499e58,0x6499e98,0x6499eb8,0x649a1f8,
    0x649a358,0x649c3e8,0x649c3f8,0x649c408,0x649d3d8,0x649d610)
# Reads of the thread-local hasher keys in those functions, modelled as in user-states-round-trip and
# clearinghouse-elements: site -> (bytes of the instructions, next instruction, registers).
# One register: `cmp byte fs:[r+0x10],0; je; movups xmm,fs:[r]; inc qword fs:[r]`, the xmm register.
# Two: `cmp byte fs:[r+0x10],0; je; mov a,fs:[r]; mov b,fs:[r+8]; lea rax,[a+1]; mov fs:[r],rax`.
KEY_SITES={
    0x4ed6574:("6441807f10000f846004000064410f100f6449ff07",0x4ed6589,(1,)),
    0x4eda323:("6441807e10000f848700000064410f100e6449ff06",0x4eda338,(1,)),
    0x4edde53:("6441807c2410000f849300000064410f100c246449ff0424",0x4edde6b,(1,)),
    0x4ee1e32:("64807d10000f848a020000644c8b6d00644c8b6508498d450164488945 00".replace(" ",""),0x4ee1e50,(x.R13,x.R12)),
}
# A function that returns the address of the keys: `mov rcx,-0x450; mov rax,fs:0; add rax,rcx;
# cmp byte fs:[rcx+0x10],0; je; ret`. Modelled whole: it returns a block holding the keys as set.
KEYS_ADDRESS=(0x484e0a0,0x484e0dc)


class Second(sz.Sizes):
    """The harness of the earlier packets with the second reader in place of the first."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        for site,(raw,after,regs) in KEY_SITES.items():
            require(blob(image,site,len(raw)//2).hex()==raw and after-site==len(raw)//2,f"thread-local site {site:#x}")
            row=x.Insn(site,after-site,"keys" if len(regs)==1 else "keys pair")
            row.data=regs[0] if len(regs)==1 else regs
            self.cache[site]=row
        require(image.exact_fde(KEYS_ADDRESS[0])==KEYS_ADDRESS,"the function that returns the address of the keys")
        self.cache[KEYS_ADDRESS[0]]=x.Insn(KEYS_ADDRESS[0],7,"keys address")

    def step(self,row):
        if row.op=="keys pair":
            k0,k1=self.hasher
            self.regs[row.data[0]],self.regs[row.data[1]]=k0,k1
            self.regs[x.RAX]=(k0+1)&rt.M64
            self.hasher=((k0+1)&rt.M64,k1)
            self.unsupported_flags.update(("cf","of","zf","sf","pf"))
            return row.next
        if row.op=="keys address":
            m=self.memory
            at=self.take(0x20)
            m.write(at,8,self.hasher[0])
            m.write(at+8,8,self.hasher[1])
            m.write(at+0x10,1,1)
            self.regs[x.RAX]=at
            back=m.read(self.regs[x.RSP],8)
            self.regs[x.RSP]+=8
            return back
        return super().step(row)

    def read(self,raw,fill=rt.POISON):
        """As clearinghouse-defaults, entering the second reader."""
        m=self.memory
        source,record,out=self.take(len(raw)+16),self.take(0x40),self.take(cd.SIZE+0x40)
        m.put_bytes(source,raw)
        rt.put(m,record,fill,fill,source,len(raw))
        m.write(record+0x20,2,1)
        m.write(record+0x22,2,rt.DEPTH)
        self.run(SECOND[0],{x.RDI:out,x.RSI:record})
        require(m.read(record,8)==fill and m.read(record+8,8)==fill,"record words +0 and +8 are not written")
        if m.read(out,8)!=rt.ERR:
            require(m.read(record+0x18,8)==0,"input used up")
            return out,None
        kind=m.read(out+8,1)
        if kind==6:
            return None,m.bytes_at(m.read(out+0x18,8),m.read(out+0x20,8)).decode()
        return None,f"error kind {kind}"


def static(image):
    """Both readers decoded side by side. Returns the counts and the pairs of functions called."""
    a0,b0,n=FIRST[0],SECOND[0],FIRST[1]-FIRST[0]
    require(SECOND[1]-SECOND[0]==n,"same length")
    cpu=sz.Sizes(image)
    left,right=blob(image,a0,n),blob(image,b0,n)
    off=count=same_address=0
    calls,data,differing={}, {},0
    shared_slots=set()
    through_slot=0
    while off<n:
        ra,rb=x.decode(cpu.read_code,a0+off),x.decode(cpu.read_code,b0+off)
        require(ra.size==rb.size and ra.op==rb.op,f"instruction at +{off:#x}")
        sa,sb=left[off:off+ra.size],right[off:off+ra.size]
        count+=1
        if ra.op in ("call","jmp","jcc") and ra.target is not None:
            if a0<=ra.target<a0+n:
                require(rb.target-b0==ra.target-a0 and sa==sb,f"branch inside at +{off:#x}")
            else:
                require(sa[:-4]==sb[:-4],f"call at +{off:#x}")
                require(calls.setdefault(ra.target,rb.target)==rb.target,f"callee of +{off:#x}")
                differing+=sa!=sb
        elif ra.rip_at is not None:
            at=off+ra.rip_at
            require(sa[:ra.rip_at]==sb[:ra.rip_at] and sa[ra.rip_at+4:]==sb[ra.rip_at+4:],f"operand at +{off:#x}")
            ta=a0+off+ra.size+int.from_bytes(left[at:at+4],"little",signed=True)
            tb=b0+off+rb.size+int.from_bytes(right[at:at+4],"little",signed=True)
            through_slot+=ra.op in ("calli","jmpi")
            if ta==tb:
                same_address+=1
                if ra.op in ("calli","jmpi"):
                    shared_slots.add(ta)
            else:
                require(data.setdefault(ta,(tb,ra.op))==(tb,ra.op),f"referent of +{off:#x}")
        else:
            require(sa==sb,f"bytes at +{off:#x}")
        off+=ra.size
    require(off==n,"both end together")
    pairs=[]
    for ta,tb in sorted(calls.items()):
        if ta==tb and ta>=PLT:
            # `_Unwind_Resume` through the procedure linkage table, which has no unwind entry.
            pairs.append((hex(ta),0,hex(tb),0,"the same entry of the linkage table"))
            continue
        fa,fb=tuple(image.fde(ta))[:2],tuple(image.fde(tb))[:2]
        require(fa[0]==ta and fb[0]==tb,"calls go to function starts")
        kind=("the same function" if ta==tb else
              "equal bytes" if fa[1]-ta==fb[1]-tb and blob(image,ta,fa[1]-ta)==blob(image,tb,fb[1]-tb) else
              "same length" if fa[1]-ta==fb[1]-tb else "other length")
        pairs.append((hex(ta),fa[1]-ta,hex(tb),fb[1]-tb,kind))
    relative=image.relative()
    inside=lambda base,va: 0<=va-base<n
    operands=[]
    word=lambda at: int.from_bytes(blob(image,at,4),"little",signed=True)
    tables=sorted(ta for ta,(tb,op) in data.items()
                  if op not in ("calli","jmpi") and inside(a0,ta+word(ta)) and inside(b0,tb+word(tb)))
    for ta,(tb,op) in sorted(data.items()):
        if op in ("calli","jmpi"):
            # A call through a slot: where each slot points.
            fa,fb=relative.get(ta),relative.get(tb)
            require(fa is not None and fb is not None,f"slot {ta:#x}")
            operands.append((hex(ta),hex(tb),"slots of a call, to the same function" if fa==fb else "slots of a call, to two functions",
                             f"{fa:#x} {fb:#x}"))
            continue
        if inside(a0,ta+word(ta)) and inside(b0,tb+word(tb)):
            # A table of 32-bit offsets from its own start into the function: a jump table. It ends
            # where the next one begins; the last one where an entry leaves the function or differs.
            later=[v for v in tables if v>ta]
            limit=(later[0]-ta)//4 if later and later[0]-ta<0x2000 else None
            entries=0
            while (entries<limit if limit is not None else
                   inside(a0,ta+word(ta+4*entries)) and ta+word(ta+4*entries)-a0==tb+word(tb+4*entries)-b0):
                require(ta+word(ta+4*entries)-a0==tb+word(tb+4*entries)-b0,f"jump table {ta:#x} entry {entries}")
                entries+=1
            operands.append((hex(ta),hex(tb),"jump tables, every entry to the same offset",
                             f"{entries} entries"+("" if limit is not None else ", end not known")))
        elif ta in relative and tb in relative:
            # Relocated words (a table of addresses): how many go on, and whether they hold the same addresses.
            words=same=0
            while ta+8*words in relative and tb+8*words in relative and words<64:
                same+=relative[ta+8*words]==relative[tb+8*words]
                words+=1
            operands.append((hex(ta),hex(tb),"tables of addresses",f"{words} words, {same} the same address"))
        elif 0x1400000<=ta<0x6000000 and tuple(image.fde(ta))[0]==ta and tuple(image.fde(tb))[0]==tb:
            la,lb=tuple(image.fde(ta))[1]-ta,tuple(image.fde(tb))[1]-tb
            operands.append((hex(ta),hex(tb),"functions taken by address",f"{la} and {lb} bytes"))
        else:
            common=0
            while common<64 and blob(image,ta+common,1)==blob(image,tb+common,1):
                common+=1
            operands.append((hex(ta),hex(tb),"read-only bytes",f"first {common} equal" if common<64 else "first 64 equal"))
    equal=sum(1 for i in range(n) if left[i]==right[i])
    return dict(length=n,instructions=count,equal_bytes=equal,calls_with_other_field=differing,
                rip_operands_same_address=same_address,rip_operand_pairs=len(data),
                shared_call_slots=sorted(hex(v) for v in shared_slots),calls_through_a_slot=through_slot,operand_pairs=operands,
                callee_pairs=pairs)


def dynamic(image):
    """Every input of the four packets through the second reader, against the lines they committed for the first."""
    out,ever=[],set()
    for name,module,cut in PACKETS:
        cpu=Second(image)
        cpu.ever=set()
        got=module.target(cpu,strict=False)[0]
        want=module.VECTORS.read_text().splitlines()
        if cut is not None:
            # The last column of collection-sizes is the number of functions entered, which differs.
            got=[line.rsplit("\t",1)[0] for line in got]
            want=[line.rsplit("\t",1)[0] for line in want]
        require(len(got)==len(want),f"{name}: number of inputs")
        differ=[i for i,(a,b) in enumerate(zip(got,want)) if a!=b]
        require(not differ,f"{name}: line {differ[:3]} differs")
        out.append(dict(packet=name,inputs=len(got),sha256=digest("".join(v+"\n" for v in got).encode())))
        ever|=cpu.seen|getattr(cpu,"ever",set())
    return out,ever


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    """clearinghouse-defaults' sample of inputs, through the second reader."""
    cpu=Second(image,patches)
    inputs={(group,label):raw for group,label,raw,_ in cd.cases()}
    out=[]
    for key in cd.SAMPLE:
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
    """The mutations of clearinghouse-defaults that lie in the first reader, made at the same offset in the second."""
    first={row["at"]:row for row in json.loads((cd.HERE/"records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)["mutations"]}
    before=sample(image)
    require(not any(v.startswith("stopped") for v in before),"sample runs")
    require(sample(image,keys=rt.OTHER_KEYS)==before,"other hasher keys")
    require(sample(image,fill=0)==before,"other fill of the record")
    records=[]
    for pc,old,new,key in cd.MUTATIONS:
        if not FIRST[0]<=pc<FIRST[1]:
            continue
        at=pc-FIRST[0]+SECOND[0]
        require(blob(image,at,1)[0]==old,f"mutation source {at:#x}")
        after=sample(image,{at:new})
        changed=[f"{group} {label}" for (group,label),a,b in zip(cd.SAMPLE,before,after) if a!=b]
        require(changed,f"mutation {at:#x}: same")
        then=after[cd.SAMPLE.index(key)]
        then=then if len(then)<90 else "read"
        was=first[hex(pc)]
        records.append(dict(at=hex(at),first_reader_at=hex(pc),original=old,replacement=new,found_with=" ".join(key),
                            then=then,changed=changed,
                            as_in_the_first_reader=changed==was["changed"] and then==was["then"],
                            first_reader_then=was["then"]))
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
    require(image.exact_fde(SECOND[0])==SECOND and image.exact_fde(FIRST[0])==FIRST,"both readers")
    for entry_,end in CALLEES.items():
        require(image.exact_fde(entry_)==(entry_,end),f"function {entry_:#x}")
    shape=static(image)
    runs,ever=dynamic(image)
    require(all(a in ever for a in CALLEES),"every listed function entered")
    result=dict(sha256=TARGET,first=[hex(v) for v in FIRST],second=[hex(v) for v in SECOND],static=shape,runs=runs,
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                mutations=controls(image),depends=depends())
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        RECORDS.write_text(text_)
    else:
        require(text_==RECORDS.read_text(),"record drift")
    kinds={}
    for row in shape["callee_pairs"]:
        kinds[row[4]]=kinds.get(row[4],0)+1
    print(f"node #115 {TARGET}")
    print(f"first reader {FIRST[0]:#x}..{FIRST[1]:#x}, second {SECOND[0]:#x}..{SECOND[1]:#x}: {shape['length']} bytes each")
    print(f"side by side: {shape['instructions']} instructions, the same operation and length at every offset; "
          f"{shape['equal_bytes']} of {shape['length']} bytes equal")
    print(f"every difference is a 4-byte relative field: {shape['calls_with_other_field']} calls and jumps out of the function, "
          f"and operands relative to the instruction ({shape['rip_operands_same_address']} name the same address in both, "
          f"the rest name {shape['rip_operand_pairs']} pairs of addresses, each first address always with the same second)")
    print(f"functions called: {len(shape['callee_pairs'])} pairs, one to one: "+", ".join(f"{v} {k}" for k,v in sorted(kinds.items())))
    kinds2={}
    for row in shape["operand_pairs"]:
        kinds2[row[2]]=kinds2.get(row[2],0)+1
    require(not any(row[2].startswith("slots of a call") for row in shape["operand_pairs"]),"every call through a slot names the same slot")
    print(f"calls through a slot: {shape['calls_through_a_slot']} sites, each naming the same slot in both readers ({len(shape['shared_call_slots'])} slots)")
    print("the pairs of addresses: "+"; ".join(f"{v} {k}" for k,v in sorted(kinds2.items())))
    for row in shape["operand_pairs"]:
        print(f"  {row[0]} and {row[1]}: {row[2]} ({row[3]})")
    for row in shape["callee_pairs"]:
        if row[4]=="other length":
            print(f"  other length: {row[0]} ({row[1]} bytes) and {row[2]} ({row[3]} bytes)")
    for row in runs:
        print(f"{row['packet']}: {row['inputs']} inputs through the second reader, every line equal to the one committed for the first")
    print(f"{sum(r['inputs'] for r in runs)} inputs in all; {len(CALLEES)} more functions entered ({result['callee_bytes']} bytes)")
    print("control: other hasher keys and other fill of record words +0 and +8: same outcomes on the sample")
    for row in result["mutations"]:
        print(f"mutation {row['at']} (first reader {row['first_reader_at']}) {row['original']:#04x} -> {row['replacement']:#04x}, "
              f"found with `{row['found_with']}`: {row['then']}; changed {len(row['changed'])} of the sample; "
              f"{'as recorded for the first reader' if row['as_in_the_first_reader'] else 'the first reader: '+row['first_reader_then']}")
    print("ok")


if __name__=="__main__":
    main()
