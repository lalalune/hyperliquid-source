"""Print the size of the ExtractIf::next body in a harness build and the relocation of its grow_one call.

Usage: python3 control.py <cargo target dir>. Reads only the compiled objects; nothing is executed.
"""
import glob,re,subprocess,sys
for o in sorted(glob.glob(sys.argv[1]+'/release/deps/mempool_extract_if-*.rcgu.o')):
    for l in subprocess.run(['nm','-S',o],capture_output=True,text=True).stdout.splitlines():
        f=l.split()
        if len(f)==4 and f[2]=='T' and re.search('9ExtractIf.*4next',f[3]):
            print('ExtractIf::next body', int(f[1],16), 'bytes (node FDE 658)')
            d=subprocess.run(['objdump','-dr','--disassemble='+f[3],o],capture_output=True,text=True).stdout
            for r in d.splitlines():
                if 'grow_one' in r and 'R_X86_64' in r: print('grow_one call relocation', r.split()[1])
