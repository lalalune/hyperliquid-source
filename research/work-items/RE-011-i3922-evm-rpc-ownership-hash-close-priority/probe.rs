// MIT. Independent ownership model; inputs are helper outcomes, not JSON.
#[derive(Clone, Copy)]
enum Close { Ok, Message(usize), Custom, Code }
fn finish(body_error: bool, close: Close) -> (u8,u8,u8) {
    // result source: 0 payload, 1 collector, 2 close.
    // cleanup: 0 none, 1 outer box, 2 message and outer, 3 custom and outer.
    match (body_error, close) {
        (false, Close::Ok) => (0,0,0),
        (false, _) => (2,0,1),
        (true, Close::Ok) => (1,0,1),
        (true, Close::Message(0)) | (true, Close::Code) => (1,1,1),
        (true, Close::Message(_)) => (1,2,1),
        (true, Close::Custom) => (1,3,1),
    }
}
fn main() {
    for body in [false,true] {
        for close in [Close::Ok,Close::Message(0),Close::Message(7),Close::Custom,Close::Code] {
            let (source,drop,decorate)=finish(body,close);
            println!("{source},{drop},{decorate}");
        }
    }
}
