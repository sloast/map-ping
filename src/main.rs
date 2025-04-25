#![allow(dead_code)]

use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    net::IpAddr,
    process,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bincode::{Decode, Encode};
use clap::Parser;
use colorous::{Color, Gradient};
use image::to_hilbert_image;
#[allow(unused_imports)]
use net::{
    gen::{PingAggregator, ResponseVec},
    ping::Pinger,
    Response, ResponseType,
};
use net::{
    packet::{IcmpEchoRequest, IcmpMessage},
    ping::{IpVer, RecvError},
};
use serde::{Deserialize, Serialize};

mod image;
mod net;

macro_rules! millis {
    ($dur:expr) => {
        $dur.as_secs_f64() * 1000.
    };
}

#[derive(clap::Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(clap::Subcommand)]
enum Commands {
    /// Ping all subnets of a given prefix length
    Gen(GenArgs),
    /// Load and map response data from a file
    Map(MapArgs),
    /// Ping a host
    Ping(PingArgs),
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.cmd {
        Commands::Ping(a) => ping(a),
        Commands::Gen(a) => gen(a),
        Commands::Map(a) => map(a),
    }
}

#[derive(Debug, Serialize, Deserialize, Encode, Decode)]
struct AggregatedData {
    ip_version: IpVer,
    n_bits: u32,
    responses: ResponseVec,
}

#[derive(clap::Args)]
struct GenArgs {
    #[arg(short, long)]
    output: String,
    #[arg(short, long)]
    bits: u32,
    #[arg(long)]
    v6: bool,
}

fn gen(args: GenArgs) -> anyhow::Result<()> {
    let ip_ver = match args.v6 {
        false => IpVer::V4,
        true => IpVer::V6,
    };
    let agg = PingAggregator::new(ip_ver)?;
    let responses = agg.enumerate_addresses(args.bits)?;

    let data = AggregatedData {
        ip_version: ip_ver,
        n_bits: args.bits,
        responses,
    };

    if args.output.ends_with(".json") {
        fs::write(args.output, serde_json::to_string(&data)?)?;
    } else {
        bincode::encode_into_std_write(
            &data,
            &mut OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(args.output)?,
            bincode::config::standard(),
        )?;
    }

    Ok(())
}

#[derive(clap::Args)]
struct MapArgs {
    #[arg(short, long)]
    input: String,
    #[arg(short, long)]
    output: String,
    #[arg(short, long, value_enum)]
    cmap: Option<CMaps>,
    #[arg(long, short = 'e')]
    show_errors: bool,
    #[arg(long, short)]
    nonlinear: bool,
    #[arg(long, short)]
    min: Option<f64>,
    #[arg(long, short)]
    scale: Option<f64>,
}

fn map(args: MapArgs) -> anyhow::Result<()> {
    let data: AggregatedData = if args.input.ends_with(".json") {
        serde_json::from_slice(&fs::read(args.input)?)?
    } else {
        bincode::decode_from_std_read(&mut File::open(args.input)?, bincode::config::standard())?
    };

    // let responses: Vec<_> = (0..2u32.pow(N_BITS)).map(Some).collect();

    let cmap = args.cmap.unwrap_or(CMaps::VIRIDIS);

    let f: Box<dyn Fn(f64) -> Color> = match cmap {
        CMaps::CUBEHELIX => Box::new(cube_helix),
        _ => Box::new(colour(cmap.into(), args.nonlinear, args.min, args.scale)),
    };

    let im = to_hilbert_image(
        colour_errors(f, args.show_errors),
        data.responses,
        data.n_bits,
    );

    im.save(args.output)?;

    Ok(())
}

#[inline]
fn colour_errors(
    f: impl Fn(f64) -> Color,
    show_errors: bool,
) -> impl Fn(Response) -> Option<Color> {
    move |res| match (res.response_type, show_errors) {
        (ResponseType::EchoReply, _) => Some(f(millis!(res.roundtrip))),
        (_, false) => None,
        (ResponseType::DestinationUnreachable(c), _) => {
            Some(colorous::REDS.eval_rational(c as usize + 15, 30))
        }
        (ResponseType::TimeExceeded(_), _) => Some(Color {
            r: 255,
            g: 150,
            b: 0,
        }),
    }
}

#[inline]
fn cube_helix(v: f64) -> Color {
    colorous::CUBEHELIX.eval_continuous(0.9 / (0.02 * v + 1.) + 0.1)
}

#[inline]
fn colour(
    grad: Gradient,
    nonlinear: bool,
    min: Option<f64>,
    scale: Option<f64>,
) -> Box<dyn Fn(f64) -> Color> {
    if nonlinear {
        let mult = 1. / scale.unwrap_or(50.);
        if let Some(m) = min {
            Box::new(move |v| grad.eval_continuous((1. - m) / (mult * v + 1.) + m))
        } else {
            Box::new(move |v| grad.eval_continuous(1. / (mult * v + 1.)))
        }
    } else {
        let max_millis: usize = scale.map(|x| x as usize).unwrap_or(300);
        let minint = min.map(|x| (x * max_millis as f64) as usize).unwrap_or(0);
        Box::new(move |v| {
            grad.eval_rational(
                max_millis - max_millis.min(v as usize) + minint,
                max_millis + minint,
            )
        })
    }
}

#[derive(clap::Args)]
struct PingArgs {
    ip: IpAddr,
    #[arg(short, long)]
    n_repeats: Option<u16>,
}

#[derive(Debug, Default)]
struct PingStats {
    n_sent: u16,
    n_recv: u16,
    times: Vec<Duration>,
}

fn ping(args: PingArgs) -> anyhow::Result<()> {
    let ver = match args.ip {
        IpAddr::V4(_) => IpVer::V4,
        IpAddr::V6(_) => IpVer::V6,
    };

    const TIMEOUT: Duration = Duration::from_millis(1000);

    let pinger = Pinger::new(ver)?;
    pinger.socket.set_read_timeout(TIMEOUT.into())?;

    let stats_m = Arc::new(Mutex::new(PingStats::default()));
    let stats_m2 = stats_m.clone();

    fn printout_stats(ip: IpAddr, stats: &PingStats) {
        println!("\n=== {} ping statistics ===", ip);
        println!(
            "{}/{} responses, {}% packet loss",
            stats.n_recv,
            stats.n_sent,
            (stats.n_sent - stats.n_recv) * 100 / stats.n_sent
        );
        println!(
            "{:.2} ms mean latency",
            stats
                .times
                .iter()
                .map(|e| e.as_secs_f32() * 1000.)
                .sum::<f32>()
                / stats.times.len() as f32
        );
    }

    ctrlc::set_handler(move || {
        let stats = stats_m2.lock().unwrap();
        printout_stats(args.ip, &stats);
        process::exit(0);
    })?;

    let n = args.n_repeats.unwrap_or(100);

    let ident = 0x11u16;

    let mut starts: Vec<Instant> = Vec::new();

    for i in 0..n {
        let begin = Instant::now();
        starts.push(begin);
        pinger.send_packet(
            &IcmpEchoRequest {
                ident,
                seq: i,
                payload: Vec::new(),
            },
            args.ip,
        )?;
        stats_m.lock().unwrap().n_sent += 1;

        let deadline = begin + TIMEOUT;

        while Instant::now() < deadline {
            let timeout = deadline.checked_duration_since(Instant::now());
            if timeout.is_none() {
                break;
            }
            pinger.socket.set_read_timeout(timeout)?;
            let resp = match pinger.recv() {
                Ok(v) => v,
                Err(e) => {
                    match e {
                        RecvError::Io(e) => {
                            if !matches!(
                                e.kind(),
                                ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                                    | ErrorKind::Interrupted
                            ) {
                                println!("error: {}", e)
                            }
                        }
                        RecvError::Decode(decode) => println!("error: {}", decode),
                    };
                    continue;
                }
            };

            match resp.msg {
                IcmpMessage::EchoReply(pk) => {
                    let after = Instant::now();
                    let roundtrip = after - starts[pk.seq as usize];

                    {
                        let mut stats = stats_m.lock().unwrap();

                        stats.n_recv += 1;
                        stats.times.push(roundtrip);
                    }
                    println!(
                        "{} -> Echo Reply ident={} seq={} time={:.2} ms",
                        resp.addr,
                        pk.ident,
                        pk.seq,
                        roundtrip.as_secs_f32() * 1000.
                    );
                }
                _ => {
                    let response = Response {
                        ip: resp.addr,
                        roundtrip: Duration::ZERO,
                        response_type: resp.msg.clone().into(),
                    };
                    println!("err: {}", response)
                }
            };
        }
    }
    printout_stats(args.ip, &stats_m.lock().unwrap());

    Ok(())
}

macro_rules! build_enum {
    ($($cmaps:ident),+) => {
        #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
        #[allow(clippy::upper_case_acronyms, non_camel_case_types)]
        enum CMaps {
            $($cmaps),+
        }
        impl From<CMaps> for colorous::Gradient {
            fn from(value: CMaps) -> Self {
                match value {
                    $(CMaps::$cmaps => colorous::$cmaps),+
                }
            }
        }
    };
}

build_enum!(
    BLUE_GREEN,
    BLUE_PURPLE,
    CIVIDIS,
    COOL,
    CUBEHELIX,
    GREEN_BLUE,
    INFERNO,
    MAGMA,
    ORANGE_RED,
    PLASMA,
    PURPLE_BLUE,
    PURPLE_BLUE_GREEN,
    PURPLE_RED,
    RED_PURPLE,
    TURBO,
    VIRIDIS,
    WARM,
    YELLOW_GREEN,
    YELLOW_GREEN_BLUE,
    YELLOW_ORANGE_BROWN,
    YELLOW_ORANGE_RED
);
