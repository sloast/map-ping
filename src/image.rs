use colorous::Color;
use image::{Rgb, RgbImage};

pub fn hilbert_transform<T: Default + Clone>(responses: &[T], n_bits: u32) -> Vec<T> {
    let mut output = vec![Default::default(); responses.len()];

    let n_layers = n_bits / 2;
    let side = 2usize.pow(n_layers);

    for (i, v) in responses.iter().enumerate() {
        let (x, y) = hilbert(n_layers - 1, i);
        output[y as usize * side + x as usize] = v.clone();
    }

    output
}

fn hilbert(layer: u32, i: usize) -> (u32, u32) {
    let (ax, ay) = if layer > 0 {
        hilbert(layer - 1, i)
    } else {
        (0, 0)
    };
    let quad = i >> (layer * 2) & 0b11;
    let m = 2u32.pow(layer);

    match quad {
        0 => (ay, ax),
        1 => (ax, ay + m),
        2 => (ax + m, ay + m),
        3 => (2 * m - ay - 1, m - ax - 1),
        _ => panic!(),
    }
}

pub fn to_hilbert_image<T>(
    f: impl Fn(T) -> Color,
    data: impl IntoIterator<Item = Option<T>>,
    n_bits: u32,
) -> RgbImage {
    let n_layers = n_bits / 2;
    let side = 2u32.pow(n_layers);

    let mut im = RgbImage::new(side, side);

    for (i, ov) in data.into_iter().enumerate() {
        if let Some(c) = ov {
            let (x, y) = hilbert(n_layers - 1, i);
            let c = f(c);
            im.put_pixel(x, y, Rgb([c.r, c.g, c.b]));
        }
    }

    im
}
