"""cfgfirst.py SCRIPT: run a packet script; its 'cargo build --config X' gets the jemalloc setting of cross/linux.toml as well, and the
objects that it makes with 'rustc --emit=obj' in a temporary folder are copied to $OBJOUT"""
import glob,os,shutil,runpy,subprocess,sys
r=subprocess.run; toml=os.environ['P']+'/cross/linux.toml'
def run(a,*k,**kw):
    if a[:1]==['cargo'] and os.environ.get('NOCARGO'): return
    if a[:1]==['cargo'] and 'build' in a: i=a.index('build')+1; a=[*a[:i],'--config',toml,*a[i:]]
    done=r(a,*k,**kw)
    if a[:1]==['rustc'] and '--emit=obj' in a and kw.get('cwd'):
        for i,f in enumerate(sorted(glob.glob(str(kw['cwd'])+'/*.o'))): shutil.copy(f,os.environ['OBJOUT'])
    return done
subprocess.run=run; sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0],run_name='__main__')
