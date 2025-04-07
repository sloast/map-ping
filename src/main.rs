#![allow(dead_code)]

use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
};

use ping::Pinger;

mod aggregator;
mod ping;

fn main() -> Result<(), Box<dyn Error>> {
    let pinger = Pinger::new_v4()?;
    pinger.ping(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))?;
    pinger.ping(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))?;

    println!("{}", pinger.recv()?);
    println!("{}", pinger.recv()?);

    Ok(())
}
