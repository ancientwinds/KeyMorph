//! Zeroize secret material. Pad buffers and states zeroize on drop.

use zeroize::Zeroize;

use crate::map::State;

pub fn wipe_state(state: &mut State) {
    state.zeroize();
}

pub fn wipe_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}
