//! TLS provider for the whole process: AWS-LC, or its FIPS 140-3 module with `--features fips`.
//! Installed once as the rustls default (ureq uses it, lettre is built against it).

/// Install the provider. Fails in a fips build if the module isn't in FIPS mode.
pub fn init() -> anyhow::Result<()> {
    #[cfg(feature = "fips")]
    {
        aws_lc_rs::try_fips_mode().map_err(|e| {
            anyhow::anyhow!("this is a FIPS build, but AWS-LC is not in FIPS mode: {e}")
        })?;
        let _ = rustls::crypto::default_fips_provider().install_default();
    }

    #[cfg(not(feature = "fips"))]
    {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    Ok(())
}

/// Crypto description for status output.
pub fn describe() -> &'static str {
    if cfg!(feature = "fips") {
        "AWS-LC FIPS 140-3 module (FIPS mode)"
    } else {
        "AWS-LC"
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_provider_installs_and_hashes_match_known_values() {
        super::init().unwrap();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        assert_eq!(
            crate::sys::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        #[cfg(feature = "fips")]
        assert!(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .fips()
        );
    }
}
