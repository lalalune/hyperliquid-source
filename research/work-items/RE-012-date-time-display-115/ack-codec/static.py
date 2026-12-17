"""Static closure of the tracker extension selection and MessagePack array route."""
from pathlib import Path
import runpy

env=runpy.run_path(str(Path(__file__).resolve().parent.parent/"ack-record"/"replay.py"))
verify,image,refs=(env[k] for k in ("verify","image","references"))
loader=verify(0x1503670,0x15039d5,"c43ebffe3cbcae7b4fe049decb6d1b80f4c2477850af60a9bc9a315052236de4",
              {0x15037b8:0x1503819,0x15037cc:0x159fca0,0x15037d3:0x1503819,
               0x150388b:0x1574d70,0x1503943:0x14a02d0,0x150394d:0x1503971})
cmp=verify(0x159fca0,0x159fde1,"ac11f05bed149a170fada78c896cfb163aa669eacdd14aa19f2e3b4132e66574",
           {0x159fca3:0x159fd95,0x159fdde:0x159fda0})
decoder=verify(0x14a02d0,0x14a0dc0,"2570fffdcb3f968541a5911edc5465f540f80f39451eb6b95fbc9a1a585f8bd8",
               {0x14a02e4:0x14a0303,0x14a0534:0x14a05af,0x14a0555:0x151c710})
seq=verify(0x151c710,0x151c938,"86b901a9f18fe516c60b1a75057ef4c40db32e51acfbb9ba22a79c5dd201c9ac",
           {0x151c7d7:0x14aeeb0,0x151c916:0x152c7a0})
record=verify(0x14aeeb0,0x14b0464,"c3835b25f8339e76276be0a92ec0054ac462b77f232751c0b71a7ad196c25d43",
              {0x14af175:0x14b1f30,0x14af194:0x14b1920,0x14af6ce:0x14b1f30})
slots=dict(refs((loader|seq|record).values()))
assert slots[0x15037c0]==0x4659e5 and slots[0x150392d]==0x4659cb
assert loader[0x1503926].operands[1].imm==32 and decoder[0x14a0520].disp==34
assert seq[0x151c727].operands[1].imm==1048576//40
assert slots[0x151c813]==0x64e0060
assert record[0x14af480].bytes[-8:]+record[0x14af491].bytes[-5:]==b"code_location"
assert slots[0x14af66a]==0x456640
for a,key in [(0x456640,b"last_seen_before"),(0x4659e5,b"rmp"),(0x4659cb,b"BugAlertAcks")]:
    assert image[a:a+len(key)]==key
    print(hex(a),key)
