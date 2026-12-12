use crate::{WireError, WireResult};

pub const MESSAGE_MAGIC: &[u8; 8] = b"LOKIRLY1";
pub const CONFIG_MAGIC: &[u8; 8] = b"LOKICFG1";
pub const SETUP_MAGIC: &[u8; 8] = b"LOKISET1";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 8 + 1 + 32;
pub const TAG_LEN: usize = 16;
pub const LENGTH_PREFIX_LEN: usize = 4;
pub const PADDING_BLOCK_LEN: usize = 1024;
pub const MAX_WIRE_LEN: usize = 65536;
const ENVELOPE_OVERHEAD: usize = HEADER_LEN + TAG_LEN + LENGTH_PREFIX_LEN;
const _: () = assert!(MAX_WIRE_LEN % PADDING_BLOCK_LEN == 0 && ENVELOPE_OVERHEAD < PADDING_BLOCK_LEN);

pub fn padded_wire_length(record_len: usize) -> WireResult<usize> {
    if record_len > MAX_WIRE_LEN - ENVELOPE_OVERHEAD {
        return Err(WireError::Bounds);
    }
    Ok((record_len + ENVELOPE_OVERHEAD).div_ceil(PADDING_BLOCK_LEN) * PADDING_BLOCK_LEN)
}

pub fn validate_wire(wire: &[u8]) -> WireResult<()> {
    if !(PADDING_BLOCK_LEN..=MAX_WIRE_LEN).contains(&wire.len())
        || wire.len() % PADDING_BLOCK_LEN != 0
    {
        return Err(WireError::Bounds);
    }
    if &wire[..8] != MESSAGE_MAGIC && &wire[..8] != CONFIG_MAGIC && &wire[..8] != SETUP_MAGIC {
        return Err(WireError::Schema);
    }
    if wire[8] != VERSION {
        return Err(WireError::Version);
    }
    Ok(())
}
