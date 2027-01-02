from pathlib import Path
from subprocess import check_output as cmd
import re

def link(archive,tmp):
    def run(*args):
        return cmd(args,cwd=tmp,text=True)
    run("ar","x",archive.resolve())
    objects=sorted(x.name for x in sorted(tmp.glob("*.o")))
    symbols=run("nm","-S",*objects)
    def symbol(key,size):
        row,=(r.split() for r in symbols.splitlines() if key in r and len(r.split())==4 and int(r.split()[1],16)==size)
        return row[-1]
    main=symbol("12invalid_type",94)
    adapter=symbol("Display",16)
    owned=symbol("5owned",145)
    dis=run("objdump","-dr",*objects)
    def body(sym):
        text=dis.split("<"+sym+">:\n")[1].split("\n\n")[0]
        print(sym,text,sep="\n")
        return text
    code=body(main)
    body(adapter)
    body(owned)
    token,=re.findall(r'GOTPCREL\s+(\S*unexpected3922\S+)-0x4',code)
    assert adapter in code and owned in code and ".Lanon" in code
    def place(got,addr):
        script=f"""SECTIONS {{
        .pattern 0x44f07a : {{ *(.rodata.str1.1) }}
        .invalid 0x5c54bd0 : {{ *(.text.{main}) }}
        .conversion 0x5c54e00 : {{ *(.text.{owned}) }}
        .adapter 0x5c57950 : {{ *(.text.{adapter}) }}
        .got {got:#x} : {{ *(.got) }}
        .got.plt : {{ *(.got.plt) }}
        .code 0x6600000 : {{ *(.text*) }}
        .const : {{ *(.rodata* .eh_frame* .gcc_except_table*) }}
        .other ALIGN(4096) : {{ *(.data*) }}
        }}"""
        # Only the invalid_type compilation unit owns this string section.
        unit,=(o for o in objects if "<"+main+">:" in run("objdump","-d",o))
        script=script.replace("*(.rodata.str1.1)",unit+"(.rodata.str1.1)")
        (tmp/"layout").write_text(script)
        run("ld","-shared","--no-relax","-T","layout","-o","placed",*objects)
        rel=run("readelf","-rW","placed")
        slot,=(int(r.split()[0],16) for r in rel.splitlines() if token in r)
        if slot==addr: print(script.strip()+"\n"+"\n".join(r for r in rel.splitlines() if token in r))
        return slot
    first=place(0x64ec400,0x64ec4f0)
    def read(name):
        run("objcopy","--dump-section",name+"=part","placed","copy")
        return (tmp/"part").read_bytes()
    before=read(".invalid")
    assert place(0x64ec400+0x64ec4f0-first,0x64ec4f0)==0x64ec4f0
    assert read(".invalid")!=before
    return [(main,read(".invalid")),(adapter,read(".adapter")),(owned,read(".conversion"))],read(".pattern")
