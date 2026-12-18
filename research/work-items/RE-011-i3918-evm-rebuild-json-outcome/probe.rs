mod candidate;
use candidate::*;
use std::io::{self, BufRead};
use std::sync::Mutex;
struct Context { fail: u64, state: u8, variant: u8, grows: Vec<String>, calls: Vec<String> }
static CTX: Mutex<Context> = Mutex::new(Context { fail:0,state:0,variant:0,grows:Vec::new(),calls:Vec::new() });
#[no_mangle]
unsafe extern "C" fn reserve(b:*mut Buffer,length:usize,n:usize,align:usize,size:usize) {
    assert_eq!((length,align,size),((*b).length,1,1));
    assert!((*b).capacity-length<n);
    CTX.lock().unwrap().grows.push(format!("{length}:{n}"));
    (*b).capacity=((*b).capacity*2).max(length+n).max(8);
}
unsafe fn append(b:*mut Buffer,s:&[u8]) {
    if (*b).capacity-(*b).length<s.len() { reserve(b,(*b).length,s.len(),1,1); }
    std::ptr::copy_nonoverlapping(s.as_ptr(),(*b).data.add((*b).length),s.len());
    (*b).length+=s.len();
}
#[no_mangle]
unsafe extern "C" fn string_body(b:*mut Buffer,p:*const u8,n:usize) {
    let s=std::slice::from_raw_parts(p,n);
    CTX.lock().unwrap().calls.push(format!("s:{}",std::str::from_utf8(s).unwrap()));
    append(b,s);
}
unsafe fn field(c:*mut Compound,p:*const u8,n:usize,v:*const u64,kind:u64)->u64 {
    let key=std::str::from_utf8(std::slice::from_raw_parts(p,n)).unwrap();
    let mut ctx=CTX.lock().unwrap();
    ctx.calls.push(format!("{key}:{}:{}:{}",*v,(*c).state,(*c).variant));
    let error=if ctx.fail==kind {0xe770000000000000+kind} else {0};
    (*c).state=if kind==1 {ctx.state&3} else {(ctx.state>>2)&3};(*c).variant=ctx.variant;
    drop(ctx);
    // A visible partial write occurs even when this modeled helper fails.
    append((*(*c).serializer).output,if kind==1 {b"G"} else {b"B"});
    error
}
#[no_mangle]
unsafe extern "C" fn gas_field(c:*mut Compound,p:*const u8,n:usize,v:*const u64)->u64 {field(c,p,n,v,1)}
#[no_mangle]
unsafe extern "C" fn bytes_field(c:*mut Compound,p:*const u8,n:usize,v:*const u64)->u64 {field(c,p,n,v,2)}
#[no_mangle]
extern "C" fn invalid_compound()->! {std::process::exit(77)}
fn main() {
    for line in io::stdin().lock().lines() {
        let row:Vec<u64>=line.unwrap().split_whitespace().map(|x|x.parse().unwrap()).collect();
        let (tag,prefix,spare,fail,state,variant,gas)=(row[0],row[1] as usize,row[2] as usize,row[3],row[4] as u8,row[5] as u8,row[6]);
        *CTX.lock().unwrap()=Context{fail,state,variant,grows:vec![],calls:vec![]};
        let mut storage=vec![0x50;512];
        let mut b=Buffer{capacity:prefix+spare,data:storage.as_mut_ptr(),length:prefix};
        let mut s=Serializer{output:&mut b};
        let v=Outcome{tag,gas,bytes:[0x123456789abcdef,0,0,0]};
        let result=unsafe{json_outcome(&v,&mut s)};
        let ctx=CTX.lock().unwrap();
        let hex=storage[..b.length].iter().map(|x|format!("{x:02x}")).collect::<String>();
        println!("{hex}\t{}\t{result}\t{}\t{}",b.capacity,ctx.grows.join(","),ctx.calls.join(","));
    }
}
