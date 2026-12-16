use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ampul_core::error::{Error, Result};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// Pure-Rust per-sandbox ephemeral X.509 v3 Root CA + dynamic leaf certificate minter
/// backed by `ring` ECDSA P-256 + SHA-256 (zero external OpenSSL / rcgen dependencies).
pub struct EphemeralCa {
    rng: SystemRandom,
    ca_key: EcdsaKeyPair,
    ca_subject_der: Vec<u8>,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    leaf_cache: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl EphemeralCa {
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| Error::NetProxy("failed to generate ephemeral CA keypair".into()))?;
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| Error::NetProxy("failed to load ephemeral CA keypair".into()))?;

        let ca_subject_der = encode_name("Ampul Ephemeral Proxy CA", "Ampul Zero-Exposure");
        let serial = random_serial(&rng)?;
        let spki = encode_ec_p256_spki(ca_key.public_key().as_ref());

        // BasicConstraints (critical): CA=TRUE
        let bc_val = der_seq(&[der_bool_true()]);
        let ext_bc = encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
        // KeyUsage (critical): keyCertSign (bit 5 = 0x04) | cRLSign (bit 6 = 0x02) -> 1 unused bit
        let ku_val = der_tlv(0x03, &[0x01, 0x06]);
        let ext_ku = encode_extension(OID_KEY_USAGE, true, &ku_val);
        let extensions = der_tlv(0xA3, &der_seq(&[ext_bc, ext_ku]));

        let tbs = encode_tbs(
            &serial,
            &ca_subject_der,
            &ca_subject_der,
            &spki,
            &extensions,
        );
        let ca_cert_der = sign_certificate(&ca_key, &rng, &tbs)?;
        let ca_cert_pem = der_to_pem(&ca_cert_der, "CERTIFICATE");

        Ok(Self {
            rng,
            ca_key,
            ca_subject_der,
            ca_cert_der,
            ca_cert_pem,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Mint a fresh X.509 v3 leaf certificate + PKCS#8 private key for `hostname` signed by this CA.
    pub fn mint_leaf_cert(&self, hostname: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|_| Error::NetProxy("failed to generate leaf ECDSA keypair".into()))?;
        let leaf_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &self.rng)
                .map_err(|_| Error::NetProxy("failed to load leaf ECDSA keypair".into()))?;

        let subject_der = encode_name(hostname, "Ampul Proxy Leaf");
        let serial = random_serial(&self.rng)?;
        let spki = encode_ec_p256_spki(leaf_key.public_key().as_ref());

        // BasicConstraints (critical): CA=FALSE (DER omits default FALSE -> empty SEQUENCE)
        let ext_bc = encode_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[]));
        // KeyUsage (critical): digitalSignature (bit 0 = 0x80) -> 7 unused bits
        let ext_ku = encode_extension(OID_KEY_USAGE, true, &der_tlv(0x03, &[0x07, 0x80]));
        // ExtendedKeyUsage: id-kp-serverAuth
        let eku_val = der_seq(&[der_oid(OID_SERVER_AUTH)]);
        let ext_eku = encode_extension(OID_EXT_KEY_USAGE, false, &eku_val);
        // SubjectAltName: DNS or IP
        let san_entry = if let Ok(ip) = hostname.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => der_tlv(0x87, &v4.octets()),
                IpAddr::V6(v6) => der_tlv(0x87, &v6.octets()),
            }
        } else {
            der_tlv(0x82, hostname.as_bytes())
        };
        let san_val = der_seq(&[san_entry]);
        let ext_san = encode_extension(OID_SUBJECT_ALT_NAME, false, &san_val);

        let extensions = der_tlv(0xA3, &der_seq(&[ext_bc, ext_ku, ext_eku, ext_san]));
        let tbs = encode_tbs(
            &serial,
            &self.ca_subject_der,
            &subject_der,
            &spki,
            &extensions,
        );
        let leaf_cert_der = sign_certificate(&self.ca_key, &self.rng, &tbs)?;
        Ok((leaf_cert_der, pkcs8.as_ref().to_vec()))
    }

    /// Return a cached `rustls::ServerConfig` presenting a CA-signed leaf cert for `hostname`.
    pub fn server_config_for_host(&self, hostname: &str) -> Result<Arc<rustls::ServerConfig>> {
        let key = hostname.to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.lock() {
            if let Some(cfg) = cache.get(&key) {
                return Ok(Arc::clone(cfg));
            }
        }
        let (leaf_der, leaf_key_der) = self.mint_leaf_cert(&key)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::NetProxy(format!("rustls versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(leaf_der),
                    CertificateDer::from(self.ca_cert_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(leaf_key_der.into()),
            )
            .map_err(|e| Error::NetProxy(format!("rustls server config for {key}: {e}")))?;
        let arc = Arc::new(server_cfg);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.insert(key, Arc::clone(&arc));
        }
        Ok(arc)
    }
}

fn random_serial(rng: &SystemRandom) -> Result<Vec<u8>> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| Error::NetProxy("CSPRNG failed generating cert serial".into()))?;
    // Ensure positive minimal DER INTEGER: clear MSB (bit 7), set bit 6 so first byte is 0x40..=0x7F.
    bytes[0] = (bytes[0] & 0x3F) | 0x40;
    Ok(der_tlv(0x02, &bytes))
}

fn encode_tbs(
    serial_tlv: &[u8],
    issuer_der: &[u8],
    subject_der: &[u8],
    spki_der: &[u8],
    extensions_tlv: &[u8],
) -> Vec<u8> {
    // version [0] EXPLICIT INTEGER v3 (2)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let sig_alg = der_seq(&[der_oid(OID_ECDSA_SHA256)]);
    // Validity: 2024-01-01 00:00:00Z .. 2035-01-01 00:00:00Z (UTCTime)
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);

    let mut content = Vec::new();
    content.extend_from_slice(&version);
    content.extend_from_slice(serial_tlv);
    content.extend_from_slice(&sig_alg);
    content.extend_from_slice(issuer_der);
    content.extend_from_slice(&validity);
    content.extend_from_slice(subject_der);
    content.extend_from_slice(spki_der);
    content.extend_from_slice(extensions_tlv);
    der_tlv(0x30, &content)
}

fn sign_certificate(
    issuer_key: &EcdsaKeyPair,
    rng: &SystemRandom,
    tbs_der: &[u8],
) -> Result<Vec<u8>> {
    let sig = issuer_key
        .sign(rng, tbs_der)
        .map_err(|_| Error::NetProxy("ECDSA cert signing failed".into()))?;
    let sig_alg = der_seq(&[der_oid(OID_ECDSA_SHA256)]);
    let mut sig_bits = Vec::with_capacity(1 + sig.as_ref().len());
    sig_bits.push(0x00); // 0 unused bits
    sig_bits.extend_from_slice(sig.as_ref());
    let sig_tlv = der_tlv(0x03, &sig_bits);

    let mut cert = Vec::with_capacity(tbs_der.len() + sig_alg.len() + sig_tlv.len() + 8);
    cert.extend_from_slice(tbs_der);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&sig_tlv);
    Ok(der_tlv(0x30, &cert))
}

fn encode_ec_p256_spki(uncompressed_pub: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
    let mut bits = Vec::with_capacity(1 + uncompressed_pub.len());
    bits.push(0x00);
    bits.extend_from_slice(uncompressed_pub);
    der_seq(&[alg, der_tlv(0x03, &bits)])
}

fn encode_name(cn: &str, org: &str) -> Vec<u8> {
    let rdn_org = der_tlv(
        0x31,
        &der_seq(&[der_oid(OID_ORG_NAME), der_tlv(0x0C, org.as_bytes())]),
    );
    let rdn_cn = der_tlv(
        0x31,
        &der_seq(&[der_oid(OID_COMMON_NAME), der_tlv(0x0C, cn.as_bytes())]),
    );
    der_seq(&[rdn_org, rdn_cn])
}

fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid)];
    if critical {
        fields.push(der_bool_true());
    }
    fields.push(der_tlv(0x04, value_der));
    der_seq(&fields)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_bool_true() -> Vec<u8> {
    vec![0x01, 0x01, 0xFF]
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 6);
    out.push(tag);
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn der_to_pem(der: &[u8], label: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;

    #[test]
    fn ephemeral_ca_leaf_passes_rustls_webpki_handshake() {
        let ca = EphemeralCa::generate().expect("generate ephemeral CA");
        assert!(ca.ca_cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
        let server_cfg = ca
            .server_config_for_host("api.allowed.test")
            .expect("mint leaf server cfg");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .expect("add root CA");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let mut client = rustls::ClientConnection::new(
            client_cfg,
            ServerName::try_from("api.allowed.test".to_string()).unwrap(),
        )
        .expect("client conn");
        let mut server = rustls::ServerConnection::new(server_cfg).expect("server conn");

        let mut buf = Vec::new();
        for _ in 0..8 {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).expect("server read_tls");
                server.process_new_packets().expect("server process");
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).expect("client read_tls");
                client.process_new_packets().expect("client process");
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "TLS client handshake incomplete");
        assert!(!server.is_handshaking(), "TLS server handshake incomplete");
    }
}
