use axum::routing::MethodRouter;
fn main(){ let r: MethodRouter<(), hyper::Body> = MethodRouter::new(); let s = r.with_state::<()>(()); std::hint::black_box(&s); let app = axum::Router::<(), hyper::Body>::new().route("/", s); std::hint::black_box(app); }
