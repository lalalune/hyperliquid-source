#[path="project.rs"] mod project;
use std::io::{self, BufRead};
fn show(v: Result<Option<Vec<u8>>, &'static str>) -> String {
    match v { Err(_) => "error".into(), Ok(None) => "unvisited".into(),
        Ok(Some(b)) => b.iter().map(|x|format!("{x:02x}")).collect() }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let p:Vec<_>=line.split_whitespace().collect();
        if p[0]=="slot" {
            let prev:u8=p[1].parse().unwrap();
            let mut slot=if prev==6 {None} else {Some(prev)};
            let mut called=false;
            let got=project::event_field(&mut slot,p[2],|| {
                called=true;
                if p[3]=="err" {Err(77u8)} else {Ok(p[3].parse().unwrap())}
            });
            let mut memory=[0xabu8;64];
            let published=project::publish_event::<u8>(slot,&mut memory);
            assert!(memory.iter().enumerate().all(|(i,b)|i==0x38 || *b==0xab));
            println!("{got:?}|{called}|{slot:?}|{published:?}|{:02x}",memory[0x38]);
            continue;
        }
        if p[0]=="names" { println!("{}",show(project::named_events(&p[1..]))); continue; }
        let head=p[1].parse().unwrap(); let count=p[2].parse().unwrap();
        let poison:u8=p[3].parse().unwrap();
        let rows:Vec<[u8;80]>=p[4..].iter().map(|s| {let mut b=[poison;80];b[0x48]=s.parse().unwrap();b}).collect();
        println!("{}",show(project::ring(&rows,head,count)));
    }
}
