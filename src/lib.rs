use std::collections::BTreeMap;
use std::io;

use io::BufWriter;
use io::Write;

use zrip::FrameEncoder;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct TinyLUT {
    v2k: BTreeMap<i32, u8>,
    k2v: BTreeMap<u8, i32>,
}

impl TinyLUT {
    pub fn has_val(&self, val: i32) -> bool {
        self.v2k.contains_key(&val)
    }
}

impl TinyLUT {
    pub fn max_key(&self) -> Option<u8> {
        self.k2v.last_key_value().map(|pair| *pair.0)
    }
}

impl TinyLUT {
    pub fn len(&self) -> usize {
        self.v2k.len()
    }

    pub fn is_empty(&self) -> bool {
        0 == self.len()
    }
}

impl TinyLUT {
    pub fn next(&self) -> Option<u8> {
        let olast_max: Option<u8> = self.max_key();
        let Some(last_max) = olast_max else {
            return Some(0);
        };

        last_max.checked_add(1)
    }
}

impl TinyLUT {
    pub fn get_key_or_insert(&mut self, val: i32) -> Result<u8, io::Error> {
        let okey: Option<u8> = self.get_key_for_int(&val);
        if let Some(key) = okey {
            return Ok(key);
        }

        let next: u8 = self
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::StorageFull, "too many ints already"))?;
        let ent = self.v2k.entry(val);
        let ru: &u8 = ent.or_insert(next);
        let key: u8 = *ru;
        self.k2v.entry(key).or_insert(val);
        Ok(key)
    }
}

impl TinyLUT {
    pub fn get_key_for_int(&self, val: &i32) -> Option<u8> {
        let ou: Option<&u8> = self.v2k.get(val);
        ou.copied()
    }
}

impl TinyLUT {
    pub fn to_skippable<W>(&self, wtr: &mut W, mno: u32) -> Result<(), io::Error>
    where
        W: Write,
    {
        let mle: [u8; 4] = mno.to_le_bytes();
        wtr.write_all(&mle)?;
        let sz: usize = self.k2v.len(); // up to 256
        let szint: usize = sz << 2; // up to 1024
        let usz: u32 = szint as u32;
        let ule: [u8; 4] = usz.to_le_bytes();
        wtr.write_all(&ule)?;
        for val in self.k2v.values() {
            let vle: [u8; 4] = val.to_le_bytes();
            wtr.write_all(&vle)?;
        }
        Ok(())
    }
}

impl TinyLUT {
    pub fn from_ints(ints: &[i32]) -> Result<Self, io::Error> {
        let mut ret = Self::default();
        for i in ints {
            ret.get_key_or_insert(*i)?;
        }
        Ok(ret)
    }
}

pub const ZSTD_SKIPPABLE_HEADER_MAGIC_NO: u32 = 0x184d_2a5e;
pub const ZSTD_SKIPPABLE_FOOTER_MAGIC_NO: u32 = 0x8f92_eab1;

pub struct SeekTable {
    pub compressed_size: u32,
    pub original_size: u32,
}

impl SeekTable {
    pub fn write_header<W>(wtr: &mut W, framesz: u32) -> Result<(), io::Error>
    where
        W: Write,
    {
        wtr.write_all(&ZSTD_SKIPPABLE_HEADER_MAGIC_NO.to_le_bytes())?;
        wtr.write_all(&framesz.to_le_bytes())?;
        Ok(())
    }

    pub fn write_footer<W>(wtr: &mut W, framecnt: u32) -> Result<(), io::Error>
    where
        W: Write,
    {
        wtr.write_all(&framecnt.to_le_bytes())?;
        wtr.write_all(&[0])?; // no checksum
        wtr.write_all(&ZSTD_SKIPPABLE_FOOTER_MAGIC_NO.to_le_bytes())?;
        Ok(())
    }

    pub fn to_writer<W>(&self, wtr: &mut W) -> Result<(), io::Error>
    where
        W: Write,
    {
        Self::write_header(wtr, 9 + 8)?; // 9+4+4(the size of the skippable)
        wtr.write_all(&self.compressed_size.to_le_bytes())?; // 4 bytes
        wtr.write_all(&self.original_size.to_le_bytes())?; // 4 bytes
        Self::write_footer(wtr, 1) // 9 bytes
    }
}

impl TinyLUT {
    pub fn ints2zeek2wtr<W>(
        ints: &[i32],
        mut wtr: W,
        level: i32,
        mno4lut: u32,
        mut buf4zstd: Vec<u8>,
    ) -> Result<(), io::Error>
    where
        W: Write,
    {
        buf4zstd.clear();

        let lut: Self = Self::from_ints(ints)?;
        lut.to_skippable(&mut wtr, mno4lut)?;
        let mut enc = FrameEncoder::new(&mut buf4zstd, level).map_err(io::Error::other)?;
        let osz: usize = ints.len(); // 1B per int(dict encoded)
        for i in ints {
            let dict_val: i32 = *i;
            let dict_key: u8 = lut.get_key_for_int(i).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("no key for the int: {dict_val}"),
                )
            })?;
            enc.write_all(&[dict_key])?;
        }
        enc.flush()?;
        let compressed: &mut Vec<u8> = enc.finish().map_err(io::Error::other)?;
        let csz: usize = compressed.len();

        let original_size: u32 = osz.try_into().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("too many ints({osz}): {e}"),
            )
        })?;
        let compressed_size: u32 = csz.try_into().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("too big compressed bytes({csz}): {e}"),
            )
        })?;
        let stab = SeekTable {
            compressed_size,
            original_size,
        };
        wtr.write_all(compressed)?;
        stab.to_writer(&mut wtr)?;
        wtr.flush()
    }
}

pub const ZSTD_SKIPPABLE_FOR_LUT_DEFAULT: u32 = 0x184d_2a5c;
pub const BUFCAP4ZSTD_DEFAULT: usize = 8192;

pub struct SimpleConfig {
    pub magic_no4lut: u32,
    pub bufcap4zstd: usize,
    pub level: i32,
}

impl Default for SimpleConfig {
    fn default() -> Self {
        Self {
            magic_no4lut: ZSTD_SKIPPABLE_FOR_LUT_DEFAULT,
            bufcap4zstd: BUFCAP4ZSTD_DEFAULT,
            level: zrip::DEFAULT_LEVEL,
        }
    }
}

impl SimpleConfig {
    pub fn ints2zeek2wtr<W>(&self, ints: &[i32], wtr: W) -> Result<(), io::Error>
    where
        W: Write,
    {
        TinyLUT::ints2zeek2wtr(
            ints,
            wtr,
            self.level,
            self.magic_no4lut,
            Vec::with_capacity(self.bufcap4zstd),
        )
    }
}

impl SimpleConfig {
    pub fn ints2zeek2stdout(&self, ints: &[i32]) -> Result<(), io::Error> {
        let o = io::stdout();
        let mut ol = o.lock();
        TinyLUT::ints2zeek2wtr(
            ints,
            BufWriter::new(&mut ol),
            self.level,
            self.magic_no4lut,
            Vec::with_capacity(self.bufcap4zstd),
        )?;
        ol.flush()
    }
}

#[cfg(test)]
mod tests {
    mod tiny_lut {
        use crate::*;

        #[test]
        fn meter() {
            let mut tlut = TinyLUT::default();
            let k4fuji = tlut.get_key_or_insert(3776).unwrap();
            let k4takao = tlut.get_key_or_insert(599).unwrap();
            let k4tree = tlut.get_key_or_insert(634).unwrap();
            let k4tower = tlut.get_key_or_insert(333).unwrap();

            assert_eq!(k4fuji, 0);
            assert_eq!(k4takao, 1);
            assert_eq!(k4tree, 2);
            assert_eq!(k4tower, 3);

            assert_eq!(Some(2), tlut.get_key_or_insert(634).ok());
        }

        #[test]
        fn full() {
            let mut tlut = TinyLUT::default();
            for i in 0..256 {
                tlut.get_key_or_insert(i).unwrap();
            }

            let rslt = tlut.get_key_or_insert(1024);
            assert!(rslt.is_err());
        }
    }
}
