//! The cryptography every TLS connection uses, server and agent alike.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;

/// aws-lc-rs, offering the post-quantum hybrid X25519MLKEM768 key exchange first so
/// what's sent today can't be read later by whoever recorded it, with the classical
/// ones after for servers that don't have it yet. Made once.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::*;

    #[test]
    fn post_quantum_key_exchange_is_offered_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&NamedGroup::X25519));
    }
}
