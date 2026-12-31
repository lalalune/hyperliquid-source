import hashlib,json,sys,struct
from pathlib import Path
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)


ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import decimal_scaled_u64 as cpu
TARGET=ROOT/'artifacts/node/115/hl-node';SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STATE=cpu.INPUT;LOW=STATE+0x1000;TARGET_WORD=LOW+8
def _pinned(name,expected):
 # SHA is the node #115 digest and STATE/LOW/TARGET_WORD the
 # pinned state layout: rebound, the range verdict spelled
 # another binary or the target word aliased the lower word;
 # deleted, they crashed raw.
 if type(_get_strict(globals(), name)) is not type(expected) or _get_strict(globals(), name)!=expected:raise ValueError('%s constant is not the pinned value'%name)
class Machine(cpu.Machine):
 def __init__(self,image):
  # Exact Image only: a subclass/fake spells the pinned bytes the
  # evaluator fetches, so its result need not be node #115's.
  if type(image) is not cpu.Image:raise ValueError('bootstrap115 image')
  super().__init__(image)
 def bounds(self,a,n,write=False):
  # Addresses/sizes are native integers and write is a plain flag:
  # bool/float spellings aliased a 1-byte access (or crashed raw in
  # the parent), a negative size qualified past the role end, and a
  # truthy non-bool silently dropped the read-only LOW role.
  if type(a) is not int or type(n) is not int or n<0 or type(write) is not bool:raise ValueError('unqualified bootstrap115 memory')
  roles=[(STATE+0x288,16),(cpu.STACK+8,8)]
  if not write:roles.append((LOW,16))
  if not any(lo<=a and a+n<=lo+size for lo,size in roles):raise ValueError('unqualified bootstrap115 memory')
 def load(self,a,n):self.bounds(a,n);return super().load(a,n)
 def reload(self,r,a,n):
  if type(r) is not int or not 0<=r<16:raise ValueError('bootstrap115 register')
  self.bounds(a,n);return super().reload(r,a,n)
 def store(self,a,n,v):
  self.bounds(a,n,True)
  if v is not None and type(v) is not int:raise ValueError('bootstrap115 store value')
  return super().store(a,n,v)
 def spill(self,a,r,n):
  if type(r) is not int or not 0<=r<16:raise ValueError('bootstrap115 register')
  self.bounds(a,n,True);return super().spill(a,r,n)
 def call(self,*args):raise ValueError('no bootstrap115 helper execution')
def put(m,a,v):
 # Same exact spellings as qword(): bool/subclass values wrote a
 # qword no exact input named, into whatever object was passed.
 if type(m) is not Machine or type(a) is not int:raise ValueError('bootstrap115 put target')
 for j,b in enumerate(qword(v).to_bytes(8,'little')):m.mem[a+j]=b
def qword(value):
 if type(value) is not int:raise ValueError('bootstrap115 qword input')
 return value&cpu.U64
def evaluate(image,lower,target):
 _pinned('SHA','a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
 if type(globals().get('STATE')) is not int or globals().get('LOW')!=STATE+0x1000 or globals().get('TARGET_WORD')!=LOW+8:raise ValueError('STATE/LOW/TARGET_WORD constant is not the pinned value')
 lower,target=qword(lower),qword(target)
 m=Machine(image);m.set_reg(cpu.RBX,STATE);m.set_reg(cpu.R14,LOW);m.set_reg(cpu.R15,TARGET_WORD);m.set_reg(cpu.RSP,cpu.STACK);m.set_reg(cpu.RBP,0x115)
 put(m,LOW,lower);put(m,TARGET_WORD,target);m.pc=0x5a88391
 for _ in range(48):
  if m.pc==0x5a88d17:return 'S',m.seen
  if m.pc==0x5a883c4:
   assert m.load(STATE+0x288,8)==lower
   return 'R',m.seen
  if m.pc==0x5a83054:return f'W\t{m.load(STATE+0x288,8)}\t{m.load(STATE+0x290,8)}',m.seen
  if not (0x5a88391<=m.pc<0x5a883c4 or 0x5a83026<=m.pc<0x5a83054):raise ValueError('bootstrap115 escaped')
  m.step()
 raise ValueError('instruction bound')
def model(lower,target):
 _pinned('SHA','a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
 lower,target=qword(lower),qword(target)
 if target>=lower and target-lower>30000:return 'S'
 if lower>target:return 'R'
 return f'W\t{lower}\t{min(target,lower+99,cpu.U64)}'
