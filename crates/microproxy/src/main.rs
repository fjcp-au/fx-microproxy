//! fx-microproxy: the session proxy, one per session (see lib.rs).

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(microproxy::main(&argv));
}
