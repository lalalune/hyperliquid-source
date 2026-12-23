"""Separate B2 compressed size, decoded capacity and response length."""
from pathlib import Path
import sys
import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-frame-slice'))
from slice import bridge, frame, LIMIT, N, require, X


def main():
    image = X.load_image()
    head = bytes.fromhex((HERE.parent/'blob-canonical-wire/corrupt.tsv').read_text().split()[0])
    follow = frame(bytes(3))
    site = 0x5a6b8ad
    at = image.offset(site)
    require(image.blob[at:at+3] == bytes.fromhex('4c89f2'), 'mov rdx,r14')
    seen = set()
    print('pair\tdeclared\tdecoded\treads\tresult\tcapacity_control')
    for k in (0, 6, 7, 8, 9):
        body = head + bytes(range(k))
        for delta in (-1, 0, 1, 2, 8, 128):
            capacity = len(body)+delta
            block = capacity.to_bytes(4,'little') + N.READER.lz4_block(body)[4:]
            wire = len(block).to_bytes(4,'big')+b'\1'+block
            run = N.READER.Run(image,'rpc',dict(time_header=True, desc='frame',limit=LIMIT))
            result = run.poll([('d',wire)],False)
            seen.update(run.m.seen)
            require(result['reads'] == [5,len(block)], result)
            require(N.READER.LZ4 in run.m.seen, 'LZ4')
            if delta < 0:
                require(result['result'] == ('err','lz4','Decompress','0'), result)
                size, error, control = '-', 'Decompress:0', '-'
            else:
                require(result['result'] == ('ok',body.hex()),result)
                mem = run.m.memory
                cap, ptr, size = [mem.read(N.READER.OUT+i,8) for i in (0,8,16)]
                require((cap,size) == (capacity,len(body)),(cap,size))
                data = mem.bytes_at(ptr,size)
                padding = bytes([0xa5])*delta
                actual, error, _ = bridge(image,cap,data,padding)
                # Negative control substitutes R15 (capacity) for R14 (length).
                inflated, control, _ = bridge(image,cap,data,padding,{site+2:0xfa})
                require((actual,inflated) == (size,cap),'length selection')
                for length, observed in [(size,error),(cap,control)]:
                    require(observed == ('integer:3:12' if length<117 else 'integer:2:12'),observed)
            print((wire+follow).hex(),capacity,size,'5,'+str(len(block)),error,control,sep='\t')
    for start,end,digest in N.fde_rows(image,{N.READER.LZ4,0x5ab4390,0x5a6a640}):
        print(hex(start),hex(end),digest,file=sys.stderr)
    decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    for pc in sorted(seen | {site}):
        if pc == site or 0x5ab4390 <= pc < 0x5ab5b4d or 0x477f8c0 <= pc < 0x477fa00:
            at = image.offset(pc)
            row = next(decoder.disasm(image.blob[at:at+15],pc,count=1))
            if pc == site or row.mnemonic.startswith(('call','ret')) or pc == N.READER.LZ4:
                print(hex(pc),image.blob[at:at+row.size].hex(),row.mnemonic,row.op_str.strip() or "-",file=sys.stderr)


if __name__ == '__main__':
    main()
