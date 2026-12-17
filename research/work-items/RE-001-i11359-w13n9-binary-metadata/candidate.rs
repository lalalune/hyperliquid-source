// SPDX-License-Identifier: MIT
// Independent reconstruction of the helper-level contract at #115 0x2774150.
// Date/time formatting is deliberately an injected boundary, not invented here.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode { Tuple, Named }
#[derive(Clone, Debug)]
#[repr(C)]
pub struct Metadata {
    pub freeze_present: u32,
    pub padding: u32,
    pub freeze: u64,
    pub hardfork_version: u64,
    pub initial_height: u64,
    pub height: u64,
    pub consensus_time: [u32; 3],
    pub wall_clock_time: [u32; 3],
}
pub trait Fields {
    fn start(&mut self, mode: Mode, count: u32) -> Result<(), u64>;
    fn key(&mut self, value: &'static str) -> Result<(), u64>;
    fn unsigned(&mut self, value: u64) -> Result<(), u64>;
    fn nil(&mut self) -> Result<(), u64>;
    fn time(&mut self, value: &[u32; 3]) -> Result<(), u64>;
}
#[inline(never)]
#[no_mangle]
pub fn metadata_candidate(m: &Metadata, mode: Mode, out: &mut dyn Fields) -> Result<(), u64> {
    out.start(mode, 6)?;
    if mode == Mode::Named { out.key("hardfork_version")?; }
    out.unsigned(m.hardfork_version)?;
    if mode == Mode::Named { out.key("initial_height")?; }
    out.unsigned(m.initial_height)?;
    if mode == Mode::Named { out.key("height")?; }
    out.unsigned(m.height)?;
    if mode == Mode::Named { out.key("scheduled_freeze_height")?; }
    // Native compares the dword to exactly 1, rather than testing nonzero.
    if m.freeze_present == 1 { out.unsigned(m.freeze)?; } else { out.nil()?; }
    if mode == Mode::Named { out.key("consensus_time")?; }
    out.time(&m.consensus_time)?;
    if mode == Mode::Named { out.key("wall_clock_time")?; }
    out.time(&m.wall_clock_time)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug, Clone, PartialEq)]
    enum E { Start(Mode,u32), Key(&'static str), U(u64), Nil, Time([u32;3]) }
    struct Sink { events: Vec<E>, fail: Option<usize> }
    impl Sink {
        fn event(&mut self, e:E) -> Result<(),u64> {
            let i=self.events.len(); self.events.push(e);
            if self.fail==Some(i) { Err(0xfeed0000+i as u64) } else { Ok(()) }
        }
    }
    impl Fields for Sink {
        fn start(&mut self,m:Mode,n:u32)->Result<(),u64>{self.event(E::Start(m,n))}
        fn key(&mut self,k:&'static str)->Result<(),u64>{self.event(E::Key(k))}
        fn unsigned(&mut self,n:u64)->Result<(),u64>{self.event(E::U(n))}
        fn nil(&mut self)->Result<(),u64>{self.event(E::Nil)}
        fn time(&mut self,t:&[u32;3])->Result<(),u64>{self.event(E::Time(*t))}
    }
    fn input(p:u32,n:u64)->Metadata {
        Metadata { freeze_present:p,padding:0xdeadbeef,freeze:n,
            hardfork_version:7,initial_height:128,height:u64::MAX,
            consensus_time:[0x11223344,0x55667788,0x99aabbcc],
            wall_clock_time:[0xddeeff00,1,2] }
    }
    // Frozen order from native call sites, independently of the candidate's control flow.
    fn expected(mode:Mode,p:u32,n:u64)->Vec<E>{
        let vals=[E::U(7),E::U(128),E::U(u64::MAX),
            if p==1 {E::U(n)} else {E::Nil},
            E::Time([0x11223344,0x55667788,0x99aabbcc]),E::Time([0xddeeff00,1,2])];
        let names=["hardfork_version","initial_height","height","scheduled_freeze_height","consensus_time","wall_clock_time"];
        let mut v=vec![E::Start(mode,6)];
        for (name,value) in names.into_iter().zip(vals){
            if mode==Mode::Named {v.push(E::Key(name));} v.push(value);
        } v
    }
    #[test]
    fn field_layout(){
        use std::mem::{offset_of,size_of};
        assert_eq!(size_of::<Metadata>(),64);
        assert_eq!(offset_of!(Metadata,freeze),8);
        assert_eq!(offset_of!(Metadata,hardfork_version),16);
        assert_eq!(offset_of!(Metadata,initial_height),24);
        assert_eq!(offset_of!(Metadata,height),32);
        assert_eq!(offset_of!(Metadata,consensus_time),40);
        assert_eq!(offset_of!(Metadata,wall_clock_time),52);
    }
    #[test]
    fn ordered_success_and_every_failure(){
        for mode in [Mode::Tuple,Mode::Named] {for p in [0,1,2,u32::MAX] {
            for n in [0,127,128,255,256,65535,65536,u32::MAX as u64,u64::MAX] {
                let want=expected(mode,p,n); let m=input(p,n);
                let mut sink=Sink{events:vec![],fail:None};
                assert_eq!(metadata_candidate(&m,mode,&mut sink),Ok(()));
                assert_eq!(sink.events,want);
                for i in 0..want.len(){
                    let mut sink=Sink{events:vec![],fail:Some(i)};
                    assert_eq!(metadata_candidate(&m,mode,&mut sink),Err(0xfeed0000+i as u64));
                    assert_eq!(sink.events,want[..=i]);
                }
            }
        }}
    }
    // Concrete MessagePack adapter. Time bytes are supplied by the caller's formatter;
    // these synthetic values do not claim to reconstruct chrono's native representation.
    struct Wire(Vec<u8>);
    impl Wire {
        fn string(&mut self,s:&str){assert!(s.len()<32);self.0.push(0xa0+s.len() as u8);self.0.extend(s.bytes());}
    }
    impl Fields for Wire {
        fn start(&mut self,m:Mode,n:u32)->Result<(),u64>{self.0.push((if m==Mode::Named {0x80}else{0x90})+n as u8);Ok(())}
        fn key(&mut self,s:&'static str)->Result<(),u64>{self.string(s);Ok(())}
        fn unsigned(&mut self,n:u64)->Result<(),u64>{
            if n<128{self.0.push(n as u8)}else if n<=255{self.0.extend([0xcc,n as u8])}
            else if n<=65535{self.0.push(0xcd);self.0.extend((n as u16).to_be_bytes())}
            else if n<=u32::MAX as u64{self.0.push(0xce);self.0.extend((n as u32).to_be_bytes())}
            else{self.0.push(0xcf);self.0.extend(n.to_be_bytes())} Ok(())
        }
        fn nil(&mut self)->Result<(),u64>{self.0.push(0xc0);Ok(())}
        fn time(&mut self,t:&[u32;3])->Result<(),u64>{self.string(if t[0]==0x11223344 {"2000-01-02T03:04:05"}else{"2001-02-03T04:05:06"});Ok(())}
    }
    #[test]
    fn scalar_wire_boundaries(){
        let cases: &[(u64,&[u8])] = &[
            (0,&[0]),(127,&[127]),(128,&[0xcc,128]),(255,&[0xcc,255]),
            (256,&[0xcd,1,0]),(65535,&[0xcd,255,255]),
            (65536,&[0xce,0,1,0,0]),
            (u32::MAX as u64,&[0xce,255,255,255,255]),
            (u64::MAX,&[0xcf,255,255,255,255,255,255,255,255])];
        for (n,expected) in cases {let mut w=Wire(vec![]);w.unsigned(*n).unwrap();assert_eq!(&w.0,expected);}
    }
    #[test]
    fn wire_fixture(){
        let mut w=Wire(vec![]);metadata_candidate(&input(0,0),Mode::Tuple,&mut w).unwrap();
        let mut frozen=vec![0x96,7,0xcc,128,0xcf,255,255,255,255,255,255,255,255,0xc0,0xb3];
        frozen.extend(b"2000-01-02T03:04:05");frozen.push(0xb3);frozen.extend(b"2001-02-03T04:05:06");
        assert_eq!(w.0,frozen);
        let mut named=Wire(vec![]);metadata_candidate(&input(1,256),Mode::Named,&mut named).unwrap();
        assert_eq!(named.0[0],0x86);
        assert!(named.0.windows(4).any(|b|b==[0xcd,1,0,0xae]));
    }
}
