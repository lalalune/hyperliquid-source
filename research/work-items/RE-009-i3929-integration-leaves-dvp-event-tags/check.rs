#[path="project.rs"] mod project;
use std::io::{self, BufRead};
fn show(v: Result<Option<Vec<u8>>, &'static str>) -> String {
    match v { Err(_) => "error".into(), Ok(None) => "unvisited".into(),
        Ok(Some(b)) => b.iter().map(|x|format!("{x:02x}")).collect() }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let p:Vec<_>=line.split_whitespace().collect();
        if p[0]=="names" { println!("{}",show(project::named_events(&p[1..]))); continue; }
        let head=p[1].parse().unwrap(); let count=p[2].parse().unwrap();
        let poison:u8=p[3].parse().unwrap();
        let rows:Vec<[u8;80]>=p[4..].iter().map(|s| {let mut b=[poison;80];b[0x48]=s.parse().unwrap();b}).collect();
        println!("{}",show(project::ring(&rows,head,count)));
    }
}
