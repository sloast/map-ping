use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    thread::{self, sleep},
    time::{Duration, Instant},
};

use dashmap::DashMap;
use fxhash::FxBuildHasher;

use super::{
    packet::IcmpMessage,
    ping::{IpVer, Pinger},
    Response,
};

pub struct PingAggregator {
    d: &'static SharedData,
}

struct SharedData {
    pinger: Pinger,
    requests: DashMap<IpAddr, Instant, FxBuildHasher>,
}

pub type ResponseVec = Vec<Option<Response>>;
pub type ResponseElem = Option<Response>;

impl PingAggregator {
    pub fn new(ip_version: IpVer) -> io::Result<Self> {
        let pinger = Pinger::new(ip_version)?;
        let requests = DashMap::with_hasher(FxBuildHasher::default());

        pinger
            .socket
            .set_read_timeout(Some(Duration::from_secs(10)))?;

        Ok(PingAggregator {
            d: Box::leak(Box::new(SharedData { pinger, requests })),
        })
    }
    pub fn new_v4() -> io::Result<Self> {
        Self::new(IpVer::V4)
    }
    pub fn new_v6() -> io::Result<Self> {
        Self::new(IpVer::V6)
    }

    fn ping(&self, addr: IpAddr) -> io::Result<()> {
        let timestamp = Instant::now();
        if let Some(v) = self.d.requests.insert(addr, timestamp) {
            panic!("{},{:?}", addr, v)
        }
        self.d.pinger.ping(addr)?;
        Ok(())
    }

    pub fn enumerate_addresses(&self, prefix_bits: u32) -> io::Result<ResponseVec> {
        self.d.requests.clear();

        let suffix_bits = 32 - prefix_bits;

        let listening = Arc::new(Mutex::new(true));
        let listening_ = listening.clone();

        let shared_d = self.d;
        let handle = thread::spawn(move || {
            let size = 2usize.pow(prefix_bits);
            let mut map = Vec::new();
            map.reserve_exact(size);
            map.resize(size, None);
            while *listening_.lock().unwrap() {
                Self::listen_for_reply(shared_d, suffix_bits, &mut map);
            }
            map
        });

        for i in 0..2u64.pow(prefix_bits) {
            let addr = Ipv4Addr::from_bits(
                ((i as u32) << suffix_bits) + if prefix_bits < 32 { 1 } else { 0 },
            );
            self.ping(addr.into())?;
            sleep(Duration::from_millis(5));
        }

        sleep(Duration::from_secs(10));
        *listening.lock().unwrap() = false;

        Ok(handle.join().expect("Error from helper thread"))
    }

    #[inline]
    fn listen_for_reply(d: &SharedData, suffix_bits: u32, map: &mut [ResponseElem]) {
        let resp = match d.pinger.recv() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}", e);
                return;
            }
        };

        let start = match match resp.msg {
            IcmpMessage::EchoReply(_) => d.requests.remove(&resp.addr).map(|x| x.1),
            _ => d.requests.get(&resp.addr).as_deref().cloned(),
        } {
            Some(v) => v,
            None => {
                eprintln!("Ping from {} not found: {:?}", resp.addr, resp);
                return;
            }
        };

        let dur = resp.timestamp - start;
        // println!("{}, {:?}", resp, dur);

        map[match resp.addr {
            IpAddr::V4(addr) => (addr.to_bits() >> suffix_bits) as usize,
            IpAddr::V6(addr) => (addr.to_bits() >> suffix_bits) as usize,
        }] = Some(Response {
            ip: resp.addr,
            roundtrip: dur,
            response_type: resp.msg.into(),
        });
    }
}
