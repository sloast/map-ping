use std::io;

use crate::ping::{IpVer, Pinger};

pub struct PingAggregator {
    pub pinger: Pinger,
}

impl PingAggregator {
    pub fn new(ip_version: IpVer) -> io::Result<Self> {
        Ok(PingAggregator {
            pinger: Pinger::new(ip_version)?,
        })
    }
}
