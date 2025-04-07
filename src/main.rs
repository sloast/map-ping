#![allow(dead_code)]

use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
    thread::sleep,
    time::Duration,
};

use aggregator::PingAggregator;
use ping::Pinger;

mod aggregator;
mod ping;

fn main() -> Result<(), Box<dyn Error>> {
    let agg = PingAggregator::new_v4()?;

    agg.enumerate_addresses(12)?;

    sleep(Duration::from_millis(10000));

    Ok(())
}

fn ping_host() -> Result<(), Box<dyn Error>> {
    let pinger = Pinger::new_v4()?;
    pinger.ping(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))?;
    pinger.ping(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))?;

    println!("{}", pinger.recv()?);
    println!("{}", pinger.recv()?);

    Ok(())
}
