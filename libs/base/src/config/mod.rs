mod direct_only;
pub mod keys;

pub use direct_only::{direct_tcp_target, is_direct_only, rendezvous_only, wait_for_direct_only};
