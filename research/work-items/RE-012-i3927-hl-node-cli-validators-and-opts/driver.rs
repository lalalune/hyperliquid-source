#![forbid(unsafe_code)]

#[global_allocator]
static ALLOCATOR: jem_shim::JemallocAbi = jem_shim::JemallocAbi;

fn main() {
    let m: hl_deps::ArgMatches = std::hint::black_box(hl_deps::ArgMatches {
        _pad: [0; 9],
        subcommand: None,
    });
    std::hint::black_box(node_lib::parse_non_validator_opts(&m));
    std::hint::black_box(node_lib::use_str_to_owned(std::hint::black_box("x")));
    std::hint::black_box(node_lib::validator_chain());
    std::hint::black_box(node_lib::validator_string());
    std::hint::black_box(node_lib::validator_u64());
    std::hint::black_box(node_lib::validator_node_ip());
    std::hint::black_box(node_lib::validator_bool());
    std::hint::black_box(node_lib::validator_user());
    std::hint::black_box(node_lib::validator_address());
}
