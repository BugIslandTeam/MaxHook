use hpac_crypto::hmac_sha256_slices;

use super::bootstrap::BootstrapExchangeMaterial;

#[derive(Debug, Clone, Copy)]
pub struct SessionProof;

impl SessionProof {
    #[must_use]
    pub fn exchange_preimage(
        material: &BootstrapExchangeMaterial,
        client_build: &str,
        public_key: &str,
        client_nonce: &str,
    ) -> String {
        let mut issued_buf = itoa::Buffer::new();
        let mut expires_buf = itoa::Buffer::new();
        let issued = issued_buf.format(material.bootstrap_issued_at);
        let expires = expires_buf.format(material.bootstrap_expires_at);
        [
            material.exchange_ticket.as_str(),
            &material.bootstrap_id,
            &material.bootstrap_binding_hash,
            client_build,
            public_key,
            client_nonce,
            issued,
            expires,
        ]
        .join("\n")
    }

    #[must_use]
    pub fn exchange_hex(
        mac_key: &[u8; 32],
        material: &BootstrapExchangeMaterial,
        client_build: &str,
        public_key: &str,
        client_nonce: &str,
    ) -> String {
        let mut issued_buf = itoa::Buffer::new();
        let mut expires_buf = itoa::Buffer::new();
        let issued = issued_buf.format(material.bootstrap_issued_at).as_bytes();
        let expires = expires_buf.format(material.bootstrap_expires_at).as_bytes();

        hex::encode(hmac_sha256_slices(
            mac_key,
            &[
                material.exchange_ticket.as_bytes(),
                b"\n",
                material.bootstrap_id.as_bytes(),
                b"\n",
                material.bootstrap_binding_hash.as_bytes(),
                b"\n",
                client_build.as_bytes(),
                b"\n",
                public_key.as_bytes(),
                b"\n",
                client_nonce.as_bytes(),
                b"\n",
                issued,
                b"\n",
                expires,
            ],
        ))
    }

    #[must_use]
    pub fn resume_preimage(
        resume_token: &str,
        client_build: &str,
        public_key: &str,
        client_nonce: &str,
    ) -> String {
        [resume_token, client_build, public_key, client_nonce].join("\n")
    }

    #[must_use]
    pub fn resume_hex(
        mac_key: &[u8; 32],
        resume_token: &str,
        client_build: &str,
        public_key: &str,
        client_nonce: &str,
    ) -> String {
        hex::encode(hmac_sha256_slices(
            mac_key,
            &[
                resume_token.as_bytes(),
                b"\n",
                client_build.as_bytes(),
                b"\n",
                public_key.as_bytes(),
                b"\n",
                client_nonce.as_bytes(),
            ],
        ))
    }
}
