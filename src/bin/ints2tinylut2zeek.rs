use std::io;
use std::process::ExitCode;

use io::BufRead;
use io::Read;

use rs_ints2tinylut2zeek::SimpleConfig;

fn io_envkey2val(key: &'static str) -> impl FnOnce() -> Result<String, io::Error> {
    move || std::env::var(key).or_else(|_| Ok(String::default()))
}

fn io_config() -> impl FnOnce() -> Result<SimpleConfig, io::Error> {
    || Ok(SimpleConfig::default())
}

fn string2u64(s: String) -> Result<u64, io::Error> {
    str::parse(&s).map_err(io::Error::other)
}

fn io_bind<F, G, T, U, E>(impure: F, pure: G) -> impl FnOnce() -> Result<U, E>
where
    F: FnOnce() -> Result<T, E>,
    G: Fn(T) -> Result<U, E>,
{
    move || {
        let t: T = impure()?;
        pure(t)
    }
}

fn io_input_bytes_max() -> impl FnOnce() -> Result<u64, io::Error> {
    io_bind(io_envkey2val("ENV_INPUT_BYTES_MAX"), string2u64)
}

fn string2bool(s: String) -> Result<bool, io::Error> {
    str::parse(&s).map_err(io::Error::other)
}

fn io_use_le() -> impl FnOnce() -> Result<bool, io::Error> {
    io_bind(io_envkey2val("ENV_USE_LITTLE_ENDIAN"), string2bool)
}

fn io_rdr2ints<R, C>(mut rdr: R, conv: C) -> impl Iterator<Item = Result<i32, io::Error>>
where
    R: BufRead,
    C: Fn([u8; 4]) -> i32,
{
    let mut buf: [u8; 4] = [0; 4];
    std::iter::from_fn(move || {
        let rslt = rdr.read_exact(&mut buf);
        let Err(e) = rslt else {
            return Some(Ok(conv(buf)));
        };
        let kind = e.kind();
        match kind {
            io::ErrorKind::UnexpectedEof => None,
            _ => Some(Err(e)),
        }
    })
}

fn io_stdin2ints() -> impl FnOnce() -> Result<Vec<i32>, io::Error> {
    || {
        let use_le: bool = io_use_le()()?;
        let bytes_max: u64 = io_input_bytes_max()()?;
        let conv = match use_le {
            true => i32::from_le_bytes,
            false => i32::from_be_bytes,
        };
        let original = io::stdin().lock();
        let taken = original.take(bytes_max);
        let rints = io_rdr2ints(taken, conv);
        rints.collect()
    }
}

fn io_main() -> impl FnOnce() -> Result<(), io::Error> {
    || {
        let ints: Vec<i32> = io_stdin2ints()()?;
        let cfg: SimpleConfig = io_config()()?;
        cfg.ints2zeek2stdout(&ints)
    }
}

fn sub() -> Result<(), io::Error> {
    io_main()()
}

fn main() -> ExitCode {
    sub().map(|_| ExitCode::SUCCESS).unwrap_or_else(|e| {
        eprintln!("{e}");

        let ibm = io_envkey2val("ENV_INPUT_BYTES_MAX")().unwrap_or_default();
        let ule = io_envkey2val("ENV_USE_LITTLE_ENDIAN")().unwrap_or_default();

        eprintln!("ENV_INPUT_BYTES_MAX: {ibm}");
        eprintln!("ENV_USE_LITTLE_ENDIAN: {ule}");

        ExitCode::FAILURE
    })
}
