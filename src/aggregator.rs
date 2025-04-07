use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    thread::{self, sleep},
    time::{Duration, Instant},
};

use dashmap::DashMap;
use fxhash::FxBuildHasher;

use crate::ping::{IpVer, Pinger};

pub struct PingAggregator<'a> {
    pub pinger: &'a Pinger,
    pub map: &'a DashMap<IpAddr, Instant, FxBuildHasher>,
}

impl PingAggregator<'_> {
    pub fn new(ip_version: IpVer) -> io::Result<Self> {
        let pinger: &_ = Box::leak(Box::new(Pinger::new(ip_version)?));
        let map: &_ = Box::leak(Box::new(DashMap::with_hasher(FxBuildHasher::default())));

        thread::spawn(move || {
            let map = map;
            let pinger = pinger;

            loop {
                let resp = match pinger.recv() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{}", e);
                        continue;
                    }
                };

                let start = match map.remove(&resp.addr) {
                    Some(v) => v.1,
                    None => {
                        eprintln!("Ping from {} not found", resp.addr);
                        continue;
                    }
                };

                let dur = resp.timestamp - start;

                println!("{}, {:?}", resp, dur);
            }
        });

        Ok(PingAggregator { pinger, map })
    }
    pub fn new_v4() -> io::Result<Self> {
        Self::new(IpVer::V4)
    }
    pub fn new_v6() -> io::Result<Self> {
        Self::new(IpVer::V6)
    }

    pub fn ping(&self, addr: IpAddr) -> io::Result<()> {
        let timestamp = Instant::now();
        if let Some(v) = self.map.insert(addr, timestamp) {
            panic!("{},{:?}", addr, v)
        }
        self.pinger.ping(addr)?;
        Ok(())
    }

    pub fn enumerate_addresses(&self, prefix_bits: u32) -> io::Result<()> {
        let suffix_bits = 32 - prefix_bits;
        for i in 0..2u64.pow(prefix_bits) {
            let addr = Ipv4Addr::from_bits(
                ((i as u32) << suffix_bits) + if prefix_bits < 32 { 1 } else { 0 },
            );
            self.ping(addr.into())?;
            sleep(Duration::from_millis(10));
        }

        Ok(())
    }
}
