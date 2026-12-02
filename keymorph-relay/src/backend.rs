//! Development mailbox. It binds the existing listener on a local address.
//! There is no cloud account and no secret file.
fn main() {
    keymorph_relay::run_dev_mailbox();
}
