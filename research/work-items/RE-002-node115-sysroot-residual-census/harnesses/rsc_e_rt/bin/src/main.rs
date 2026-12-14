#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
use hl_rsc_e_rt_lib as l;
use std::io::Write;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n = a.len() as u64;
    if n < 2 { return; }
    println!("n={n}");
    eprintln!("e={n}");
    match a[1].as_str() {
        "f" => {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&a[2]).unwrap());
            l::bw_file_all(&mut w, a[0].as_bytes()).unwrap();
            l::bw_file_write(&mut w, a[0].as_bytes()).unwrap();
            l::bw_file_fmt(&mut w, n).unwrap();
            l::bw_file_flush(&mut w).unwrap();
            let mut f = std::fs::File::create(&a[3]).unwrap();
            l::file_fmt(&mut f, n).unwrap();
            l::file_all(&mut f, a[1].as_bytes()).unwrap();
            let mut d = l::dyn_writer(&a[2]).unwrap();
            writeln!(d, "{n}").unwrap();
            let mut d2 = l::dyn_writer_cap(&a[3], 4096).unwrap();
            d2.write_all(a[2].as_bytes()).unwrap();
        }
        "c" => { println!("{:?}", l::cmd(&a[2]).map(|s| s.success())); println!("{:?}", l::cmd_out(&a[2]).map(|o| o.stdout.len())); }
        "j" => { println!("{} {}", l::join(&a), l::join_str(&a.iter().map(|s| s.as_str()).collect::<Vec<_>>())); }
        "t" => { println!("{} {} {}", l::tl_push(a[0].clone()), l::spawn_join(n), l::spawn_named(n)); l::sleep(std::time::Duration::from_millis(n)); }
        "w" => { hl_rsc_e_rt_bw::run(&a[2], a[0].as_bytes()); }
        "2" => { let x = l::sets::build20(&a); let y = l::sets::build20(&a[2..]); println!("{}", hl_rsc_e_rt_s20::diff(&x, &y).len()); }
        "u" => { println!("{}", hl_rsc_e_rt_tl2::push(Box::new(a[0].clone()))); }
        "l" => { println!("{}", hl_rsc_e_rt_tl::push(a[0].clone())); }
        "e" => { let mut w = l::bw_file_new_expect(&a[2]); l::bw_file_all_expect(&mut w, a[0].as_bytes()); l::bw_file_flush_expect(&mut w); }
        "s" => {
            use l::sets::*;
            let (x, y) = (build20(&a), build20(&a[2..]));
            println!("{} {} {} {}", d20_set(&x, &y).len(), d20_set_copied(&x, &y).len(), d20_vec(&x, &y).len(), d20_vec_cloned(&x, &y).len());
            let (x, y) = (build4(&a), build4(&a[2..]));
            println!("{} {}", d4_vec(&x, &y).len(), d4_set(&x, &y).len());
            let (x, y) = (buildip(&a), buildip(&a[2..]));
            println!("{} {}", dip_vec(&x, &y).len(), dip_set(&x, &y).len());
        }
        _ => { l::stdout_fmt(n).unwrap(); l::stderr_fmt(n).unwrap(); }
    }
}
