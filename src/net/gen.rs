use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Rem,
    sync::{Arc, Mutex},
    thread::{self, sleep},
    time::{Duration, Instant},
};

use dashmap::DashMap;
use fxhash::FxBuildHasher;

use crate::{
    net::{packet::IcmpDecodeError, ResponseType},
    AggregatedData,
};

use super::{
    packet::{DatagramDecodeError, IcmpMessage},
    ping::{IpVer, Pinger, RecvError},
    Response,
};

pub struct PingAggregator {
    d: &'static SharedData,
    ip_ver: IpVer,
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
            ip_ver: ip_version,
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

        let suffix_bits = match self.ip_ver {
            IpVer::V4 => 32,
            IpVer::V6 => 128,
        } - prefix_bits;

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

        const PROGRESS_BAR_LEN: u64 = 32;
        let n = 2u64.pow(prefix_bits);

        let mut spinner = "\u{2807}\u{280B}\u{2819}\u{2838}\u{2834}\u{2826}"
            .chars()
            .cycle();
        let start = Instant::now();

        for i in 0..n {
            if i % 20 == 0 {
                let c = i * PROGRESS_BAR_LEN / n;
                let time = Instant::now() - start;
                print!(
                    "  {} [{:02}:{:02}:{:05.2}] {}{} {}%   \r",
                    spinner.next().unwrap(),
                    time.as_secs() / 3600,
                    (time.as_secs() / 60) % 60,
                    time.as_secs_f32().rem(60.),
                    "\u{2588}".repeat(c as usize),
                    " ".repeat((PROGRESS_BAR_LEN - c) as usize),
                    i * 100 / n
                );
                io::stdout().flush()?;
            }
            let addr: IpAddr = match self.ip_ver {
                IpVer::V4 => Ipv4Addr::from_bits(
                    ((i as u32) << suffix_bits) + if prefix_bits < 32 { 1 } else { 0 },
                )
                .into(),
                IpVer::V6 => Ipv6Addr::from_bits((i as u128) << suffix_bits).into(),
            };
            self.ping(addr)
                .unwrap_or_else(|e| eprintln!("Error sending ping: {}", e));
            sleep(Duration::from_millis(5));
        }

        let time = Instant::now() - start;
        println!(
            "  \u{2713} [{:02}:{:02}:{:05.2}] {} {}%   ",
            time.as_secs() / 3600,
            (time.as_secs() / 60) % 60,
            time.as_secs_f32().rem(60.),
            "\u{2588}".repeat(PROGRESS_BAR_LEN as usize),
            100
        );
        println!("Waiting for responses...");

        sleep(Duration::from_secs(1));
        *listening.lock().unwrap() = false;

        let result = handle.join().expect("Error from helper thread");
        println!(
            "Done! {} / {} responses",
            result
                .iter()
                .filter(|or| match or {
                    Some(r) => matches!(r.response_type, ResponseType::EchoReply),
                    None => false,
                })
                .count(),
            result.len()
        );
        Ok(result)
    }

    #[inline]
    fn listen_for_reply(d: &SharedData, suffix_bits: u32, map: &mut [ResponseElem]) {
        let resp = match d.pinger.recv() {
            Ok(v) => v,
            Err(e) => {
                match e {
                    RecvError::Decode(DatagramDecodeError::Icmp(IcmpDecodeError::Ignored(_))) => {
                        return
                    }
                    RecvError::Io(ref ioerr) => {
                        if matches!(ioerr.kind(), io::ErrorKind::WouldBlock) {
                            return;
                        }
                    }
                    _ => (),
                }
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

    pub fn enumerate_addresses_fix_missing(
        &self,
        data: &AggregatedData,
    ) -> io::Result<ResponseVec> {
        self.d.requests.clear();

        let prefix_bits = data.n_bits;
        let suffix_bits = match self.ip_ver {
            IpVer::V4 => 32,
            IpVer::V6 => 128,
        } - prefix_bits;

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

        const PROGRESS_BAR_LEN: u64 = 32;
        let n = 2u64.pow(prefix_bits);

        let mut spinner = "\u{2807}\u{280B}\u{2819}\u{2838}\u{2834}\u{2826}"
            .chars()
            .cycle();
        let start = Instant::now();

        for (i, addr) in data
            .responses
            .iter()
            .enumerate()
            .filter_map(|(i, r)| match r {
                Some(inner) => {
                    if matches!(
                        inner.response_type,
                        ResponseType::DestinationUnreachable(13)
                    ) {
                        Some((i, inner.ip))
                    } else {
                        None
                    }
                }
                None => None,
            })
        {
            if i % 20 == 0 {
                let c = i * (PROGRESS_BAR_LEN / n) as usize;
                let time = Instant::now() - start;
                print!(
                    "  {} [{:02}:{:02}:{:05.2}] {}{} {}%   \r",
                    spinner.next().unwrap(),
                    time.as_secs() / 3600,
                    (time.as_secs() / 60) % 60,
                    time.as_secs_f32().rem(60.),
                    "\u{2588}".repeat(c),
                    " ".repeat(PROGRESS_BAR_LEN as usize - c),
                    i as u64 * 100 / n
                );
                io::stdout().flush()?;
            }
            self.ping(addr)
                .unwrap_or_else(|e| eprintln!("Error sending ping: {}", e));
            sleep(Duration::from_millis(5));
        }

        let time = Instant::now() - start;
        println!(
            "  \u{2713} [{:02}:{:02}:{:05.2}] {} {}%   ",
            time.as_secs() / 3600,
            (time.as_secs() / 60) % 60,
            time.as_secs_f32().rem(60.),
            "\u{2588}".repeat(PROGRESS_BAR_LEN as usize),
            100
        );
        println!("Waiting for responses...");

        sleep(Duration::from_secs(1));
        *listening.lock().unwrap() = false;

        let result = handle.join().expect("Error from helper thread");

        println!(
            "Done! {} / {} responses",
            result
                .iter()
                .filter(|or| match or {
                    Some(r) => matches!(r.response_type, ResponseType::EchoReply),
                    None => false,
                })
                .count(),
            result.len()
        );
        Ok(result)
    }
}
