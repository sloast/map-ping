#![allow(dead_code)]

use std::{error::Error, fs, net::IpAddr};

use anyhow::Ok;
use clap::Parser;
use colorous::Color;
use image::to_hilbert_image;
use net::ping::IpVer;
#[allow(unused_imports)]
use net::{
    gen::{PingAggregator, ResponseVec},
    ping::Pinger,
    Response, ResponseType,
};
use serde::{Deserialize, Serialize};

mod image;
mod net;

#[derive(clap::Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(clap::Subcommand)]
enum Commands {
    /// Ping a host
    Ping { ip: IpAddr },
    /// Ping all subnets of a given prefix length
    Gen(GenArgs),
    /// Load and map response data from a file
    Map(MapArgs),
}

#[derive(clap::Args)]
struct GenArgs {
    output: String,
    #[arg(short, long)]
    bits: u32,
    #[arg(long)]
    v6: bool,
}

#[derive(clap::Args)]
struct MapArgs {
    path: String,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.cmd {
        Commands::Ping { ip } => ping(ip),
        Commands::Gen(a) => agg_v4(a),
        Commands::Map(a) => map(a),
    }
}

fn map(args: MapArgs) -> anyhow::Result<()> {
    let data: AggregatedData = serde_json::from_slice(&fs::read(args.path)?)?;

    // let responses: Vec<_> = (0..2u32.pow(N_BITS)).map(Some).collect();

    let im = to_hilbert_image(
        colour_errors(colour(colorous::VIRIDIS)),
        data.responses,
        data.n_bits,
    );

    im.save("output.png")?;

    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct AggregatedData {
    ip_version: IpVer,
    n_bits: u32,
    responses: ResponseVec,
}

fn agg_v4(args: GenArgs) -> anyhow::Result<()> {
    let agg = PingAggregator::new_v4()?;
    let responses = agg.enumerate_addresses(args.bits)?;

    let data = AggregatedData {
        ip_version: IpVer::V4,
        n_bits: args.bits,
        responses,
    };

    let slice: &[_] = &data.responses;
    fs::write(args.output, serde_json::to_string(slice)?)?;

    Ok(())
}

fn ping(ip: IpAddr) -> anyhow::Result<()> {
    let ver = match ip {
        IpAddr::V4(_) => IpVer::V4,
        IpAddr::V6(_) => IpVer::V6,
    };

    let pinger = Pinger::new(ver)?;

    pinger.ping(ip)?;

    let resp = pinger.recv()?;

    println!("{}", resp);

    Ok(())
}

#[inline]
fn colour_errors(f: impl Fn(u32) -> Color) -> impl Fn(Response) -> Option<Color> {
    move |res| match res.response_type {
        ResponseType::EchoReply => Some(f(res.roundtrip.as_millis() as u32)),
        ResponseType::DestinationUnreachable(c) => {
            Some(colorous::REDS.eval_rational(c as usize + 20, 35))
        }
        ResponseType::TimeExceeded(_)
        | ResponseType::RedirectMessage(_)
        | ResponseType::EchoRequest => None,
    }
}

#[inline]
fn cube_helix(v: u32) -> Color {
    colorous::CUBEHELIX.eval_continuous(0.9 / (0.02 * v as f64 + 1.) + 0.1)
}

#[inline]
fn colour(grad: colorous::Gradient) -> impl Fn(u32) -> Color {
    const MAX_MILLIS: usize = 300;
    move |v| grad.eval_rational(MAX_MILLIS - MAX_MILLIS.min(v as usize), MAX_MILLIS)
}

const TEST_RESPONSES: [Option<u32>; 256] = [
    None,
    Some(5),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(19),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(9),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(17),
    None,
    None,
    None,
    None,
    None,
    None,
    Some(142),
    None,
    None,
    None,
    None,
    Some(172),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(266),
    Some(324),
    None,
    None,
    None,
    None,
    None,
    None,
    Some(121),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(26),
    None,
    None,
    Some(8),
    Some(27),
    None,
    None,
    None,
    Some(18),
    None,
    Some(35),
    None,
    Some(20),
    None,
    Some(24),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(84),
    None,
    None,
    None,
    Some(114),
    None,
    None,
    None,
    None,
    Some(16),
    None,
    None,
    None,
    None,
    None,
    Some(272),
    Some(192),
    None,
    None,
    None,
    Some(339),
    Some(280),
    None,
    None,
    None,
    None,
    Some(235),
    Some(0),
    None,
    None,
    Some(8),
    Some(183),
    None,
    None,
    None,
    None,
    Some(130),
    None,
    Some(194),
    None,
    Some(359),
    None,
    Some(102),
    Some(206),
    Some(273),
    Some(15),
    None,
    Some(107),
    None,
    None,
    None,
    Some(75),
    None,
    None,
    None,
    None,
    None,
    Some(357),
    None,
    Some(91),
    None,
    Some(81),
    None,
    None,
    None,
    Some(231),
    Some(120),
    Some(173),
    Some(218),
    Some(178),
    None,
    None,
    None,
    Some(137),
    Some(135),
    None,
    None,
    None,
    Some(22),
    Some(231),
    None,
    Some(294),
    None,
    None,
    None,
    None,
    Some(162),
    Some(197),
    Some(103),
    None,
    None,
    None,
    None,
    Some(13),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(207),
    None,
    None,
    None,
    None,
    Some(210),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(265),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];
