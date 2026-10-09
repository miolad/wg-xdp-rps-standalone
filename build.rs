use std::{env, path::PathBuf};
use libbpf_cargo::{SkeletonBuilder, util::CargoWarningFormatter};

const SRC: &str = "src/bpf/prog.bpf.c";

fn main() {
    let () = tracing_subscriber::fmt()
        .event_format(CargoWarningFormatter)
        .init();

    let out_dir = PathBuf::from(
        env::var_os("OUT_DIR").expect("OUT_DIR not set")
    );

    let mut builder = SkeletonBuilder::new();

    builder
        .source(SRC)
        .obj(out_dir.join("prog.bpf.o"));

    if cfg!(feature = "extract-tx-keys") {
        builder.clang_args([
            "-DEXTRACT_TX_KEYS"
        ]);
    }

    builder.build_and_generate(out_dir.join("bpf.rs"))
        .unwrap();

    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-changed=src/bpf/chacha20.h");
}
