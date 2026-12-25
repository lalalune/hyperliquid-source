"""One-byte controls against interpreter input overlays. The ELF is unchanged."""
import sys
from vectors import Run, START, cases, load_image, need
from producer_vectors import BUILD, WIDTH, Producer, batches

def controls(image):
    clamp=Run(image)
    producer=Producer(image)
    data={c.name:c for c in cases()}
    upstream={c.name:c for c in batches()}
    def probe(label,va,at,old,new,case,tree=False,exception=None):
        test=clamp if va==START else producer
        engine=test.m
        call=test.run if va==START else test.collect
        row=(data if va==START else upstream)[case]
        expected=call(row,tree)
        pc=va+at
        need(engine.read_code(pc,1)==bytes([old]),label+' original byte')
        engine.patches={pc:new}
        engine.cache.clear()
        try:
            actual=call(row,tree)
        except ValueError as err:
            need(exception is not None and str(err)==exception,label+" unexpected error")
        else:
            need(exception is None and actual!=expected,label+" insensitive")
        finally:
            engine.patches.clear()
            engine.cache.clear()
        print('rejected',label,hex(pc),f'{old:02x}->{new:02x}',case,'tree' if tree else 'ring')

    probe('end-tag',START,0x1a9,2,1,'amount-0')
    probe('excluded',START,0x313,0x84,0x85,'excluded')
    probe('excluded-tree',START,0x2c6,0x84,0x85,'excluded',True)
    probe('band',START,0x465,0x5d,0x5f,'mark-0')
    probe('unit-floor',START,0x5d6,1,0,'band-0-0.0-0')
    probe('cap-min',START,0x66b,0x42,0x47,'cap-99')
    probe('mode',START,0x798,2,3,'mode-2-125')
    probe('first-exempt',START,0x7ad,125,124,'mode-2-125')
    probe('second-exempt',START,0x7b7,135,134,'mode-2-135')
    probe('enabled',START,0x7d7,0x84,0x85,'stale')
    probe('threshold',START,0x7ed,0x9f,0x9d,'amount-10000000000000')
    probe('missing-value',START,0xa3b,1,0,'absent-low')
    probe('mark-write',START,0xa8e,32,40,'stale',exception='write outside mark/stamp')
    probe('alert-code',START,0xb25,8,9,'stale',exception='alert order/code')
    probe('first-skip',BUILD,0x92,0x75,0x74,'skip-first')
    probe('next-skip',BUILD,0x337,0x75,0x74,'grow-1.0')
    probe('mark-offset',BUILD,0x123,32,40,'product-2-1')
    probe('first-signed-fit',BUILD,0x22d,0x99,0x98,'product-0-9223372036854775808')
    probe('next-signed-fit',BUILD,0x4a5,0x99,0x98,'product-0-9223372036854775808')
    probe('first-product-overflow',BUILD,0x1ec,0x90,0x91,'product-4-9223372036854775807')
    probe('next-product-overflow',BUILD,0x487,0x90,0x91,'product-4-9223372036854775807')
    probe('factor',BUILD,0x218,0x59,0x58,'grow-1.5')
    probe('width-selector',WIDTH,0x7b,0x84,0x85,'width-1-1-0.125-0.375')
    probe('tier-ring',WIDTH,0x32a,6,7,'lev-6')
    probe('tier-tree',WIDTH,0x2ed,6,7,'lev-6',True)
    probe('reciprocal',WIDTH,0x3a1,0x5e,0x59,'lev-6')
    probe('builtin-threshold',WIDTH,0x32a,6,7,'builtin-6')
    probe('builtin-reciprocal',WIDTH,0x3a1,0x5e,0x59,'builtin-49')
if __name__=='__main__':
    controls(load_image())
