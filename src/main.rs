mod bpf {
    include!(concat!(env!("OUT_DIR"), "/bpf.rs"));
}

use std::{io::Write, mem::MaybeUninit};
use bpf::ProgSkelBuilder;
use libbpf_rs::{MapCore, MapFlags, libbpf_sys::bpf_cpumap_val, num_possible_cpus, skel::{OpenSkel, Skel, SkelBuilder}};
use clap::Parser;
use nix::net::if_::if_nametoindex;

#[derive(Parser)]
struct Args {
    /// Interface on which to attach the XDP program
    #[clap(short = 'i', long)]
    xdp_iface: String,

    /// Size of the XDP CPUMAP queue at the target CPU
    #[clap(short = 'q', default_value_t = 512)]
    cpumap_qsize: u32
}

#[cfg(feature = "extract-tx-keys")]
#[repr(C)]
struct HashKey {
    // Little-endian
    key_idx: u32,
    incoming_port: u16
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let xdp_iface_idx = if_nametoindex(args.xdp_iface.as_str())? as i32;
    println!("Attaching to interface {} (index {})", args.xdp_iface, xdp_iface_idx);

    #[cfg(debug_assertions)]
    let mut skel_builder = ProgSkelBuilder::default();
    #[cfg(debug_assertions)]
    skel_builder.obj_builder.debug(true);

    #[cfg(not(debug_assertions))]
    let skel_builder = ProgSkelBuilder::default();

    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = skel_builder.open(&mut open_object)?;

    let num_possible_cpus = num_possible_cpus()? as u32;
    open_skel.maps.cpu_map.set_max_entries(num_possible_cpus)?;
    open_skel.maps.bss_data.as_mut().unwrap().num_possible_cpus = num_possible_cpus;

    let mut skel = open_skel.load()?;
    skel.attach()?;

    // Populate CPUMAP
    for cpu in 0..num_possible_cpus {
        let val = bpf_cpumap_val {
            qsize: args.cpumap_qsize,
            ..Default::default()
        };
        skel.maps.cpu_map.update(
            &cpu.to_ne_bytes(),
            unsafe { std::slice::from_raw_parts(&raw const val as *const u8, std::mem::size_of_val(&val)) },
            MapFlags::ANY
        )?;
    }

    skel.links.wg_xdp_steering = Some(skel.progs.wg_xdp_steering.attach_xdp(xdp_iface_idx)?);

    loop {
        #[cfg(feature = "extract-tx-keys")]
        print!("[q]uit, [d]ump keys: ");
        #[cfg(not(feature = "extract-tx-keys"))]
        print!("[q]uit: ");
        std::io::stdout().flush()?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;

        match input.trim() {
            "q" => break,

            #[cfg(feature = "extract-tx-keys")]
            "d" => {
                println!("WireGuard tx keys:");
                for k in skel.maps.tx_keys.keys() {
                    assert_eq!(k.len(), std::mem::size_of::<HashKey>());

                    let Some(val) = skel.maps.tx_keys.lookup(&k, MapFlags::ANY)? else {
                        continue;
                    };
                    let key = unsafe {
                        std::mem::transmute_copy::<[u8; std::mem::size_of::<HashKey>()], HashKey>(k.as_slice().try_into().unwrap())
                    };

                    print!("\tKey index: {}, incoming port: {}, ChaCha20 key: 0x", key.key_idx, key.incoming_port);
                    for c in &val {
                        print!("{:02x}", c);
                    }
                    println!();
                }
            },
            _ => println!("Invalid input"),
        }
    }

    println!("Exiting...");

    Ok(())
}
