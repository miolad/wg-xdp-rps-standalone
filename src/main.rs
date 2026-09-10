mod bpf {
    include!(concat!(env!("OUT_DIR"), "/bpf.rs"));
}

use std::{mem::MaybeUninit, sync::{Arc, Barrier}};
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

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let xdp_iface_idx = if_nametoindex(args.xdp_iface.as_str())? as i32;
    println!("Attaching to interface {} (index {})", args.xdp_iface, xdp_iface_idx);

    let mut skel_builder = ProgSkelBuilder::default();
    skel_builder.obj_builder.debug(true);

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

    let barrier = Arc::new(Barrier::new(2));
    let barrier_clone = Arc::clone(&barrier);

    ctrlc::set_handler(move || {
        barrier_clone.wait();
    })?;

    barrier.wait();
    println!("Exiting...");

    Ok(())
}
