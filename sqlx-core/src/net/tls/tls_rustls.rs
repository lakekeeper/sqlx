use std::future;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use rustls::{
    client::{
        danger::{ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{
        pem::{self, PemObject},
        CertificateDer, PrivateKeyDer, ServerName, UnixTime,
    },
    CertificateError, ClientConfig, ClientConnection, Error as TlsError, RootCertStore,
};

use crate::error::Error;
use crate::io::ReadBuf;
use crate::net::tls::util::StdSocket;
use crate::net::tls::TlsConfig;
use crate::net::Socket;

pub struct RustlsSocket<S: Socket> {
    inner: StdSocket<S>,
    state: ClientConnection,
    close_notify_sent: bool,
}

impl<S: Socket> RustlsSocket<S> {
    fn poll_complete_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.state.complete_io(&mut self.inner) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.inner.poll_ready(cx))?;
                }
                ready => return Poll::Ready(ready.map(|_| ())),
            }
        }
    }

    async fn complete_io(&mut self) -> io::Result<()> {
        future::poll_fn(|cx| self.poll_complete_io(cx)).await
    }
}

impl<S: Socket> Socket for RustlsSocket<S> {
    fn try_read(&mut self, buf: &mut dyn ReadBuf) -> io::Result<usize> {
        self.state.reader().read(buf.init_mut())
    }

    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.state.writer().write(buf) {
            // Returns a zero-length write when the buffer is full.
            Ok(0) => Err(io::ErrorKind::WouldBlock.into()),
            other => other,
        }
    }

    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_complete_io(cx)
    }

    fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_complete_io(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_complete_io(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.close_notify_sent {
            self.state.send_close_notify();
            self.close_notify_sent = true;
        }

        ready!(self.poll_complete_io(cx))?;

        // Server can close socket as soon as it receives the connection shutdown request.
        // We shouldn't expect it to stick around for the TLS session to close cleanly.
        // https://security.stackexchange.com/a/82034
        let _ = ready!(self.inner.socket.poll_shutdown(cx));

        Poll::Ready(Ok(()))
    }
}

pub async fn handshake<S>(socket: S, tls_config: TlsConfig<'_>) -> Result<RustlsSocket<S>, Error>
where
    S: Socket,
{
    #[cfg(all(
        feature = "_tls-rustls-aws-lc-rs",
        not(feature = "_tls-rustls-ring-webpki"),
        not(feature = "_tls-rustls-ring-native-roots")
    ))]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    #[cfg(any(
        feature = "_tls-rustls-ring-webpki",
        feature = "_tls-rustls-ring-native-roots"
    ))]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    // Unwrapping is safe here because we use a default provider.
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();

    // authentication using user's key and its associated certificate
    let user_auth = match (tls_config.client_cert_path, tls_config.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_chain = certs_from_pem(cert_path.data().await?)?;
            let key_der = private_key_from_pem(key_path.data().await?)?;
            Some((cert_chain, key_der))
        }
        (None, None) => None,
        (_, _) => {
            return Err(Error::Configuration(
                "user auth key and certs must be given together".into(),
            ))
        }
    };

    let config = if tls_config.accept_invalid_certs {
        if let Some(user_auth) = user_auth {
            config
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier { provider }))
                .with_client_auth_cert(user_auth.0, user_auth.1)
                .map_err(Error::tls)?
        } else {
            config
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier { provider }))
                .with_no_client_auth()
        }
    } else {
        let cert_store = root_cert_store(tls_config.root_cert_path).await?;

        if tls_config.accept_invalid_hostnames {
            let verifier = WebPkiServerVerifier::builder(Arc::new(cert_store))
                .build()
                .map_err(|err| Error::Tls(err.into()))?;

            if let Some(user_auth) = user_auth {
                config
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoHostnameTlsVerifier { verifier }))
                    .with_client_auth_cert(user_auth.0, user_auth.1)
                    .map_err(Error::tls)?
            } else {
                config
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoHostnameTlsVerifier { verifier }))
                    .with_no_client_auth()
            }
        } else if let Some(user_auth) = user_auth {
            config
                .with_root_certificates(cert_store)
                .with_client_auth_cert(user_auth.0, user_auth.1)
                .map_err(Error::tls)?
        } else {
            config
                .with_root_certificates(cert_store)
                .with_no_client_auth()
        }
    };

    let host = ServerName::try_from(tls_config.hostname.to_owned()).map_err(Error::tls)?;

    let mut socket = RustlsSocket {
        inner: StdSocket::new(socket),
        state: ClientConnection::new(Arc::new(config), host).map_err(Error::tls)?,
        close_notify_sent: false,
    };

    // Performs the TLS handshake or bails
    socket.complete_io().await?;

    Ok(socket)
}

fn certs_from_pem(pem: Vec<u8>) -> Result<Vec<CertificateDer<'static>>, Error> {
    CertificateDer::pem_slice_iter(&pem)
        .map(|result| result.map_err(|err| Error::Tls(err.into())))
        .collect()
}

fn private_key_from_pem(pem: Vec<u8>) -> Result<PrivateKeyDer<'static>, Error> {
    match PrivateKeyDer::from_pem_slice(&pem) {
        Ok(key) => Ok(key),
        Err(pem::Error::NoItemsFound) => Err(Error::Configuration("no keys found pem file".into())),
        Err(e) => Err(Error::Configuration(e.to_string().into())),
    }
}

/// The trust store a connection is built on.
///
/// Without a root certificate, the built-in roots. With one, only the certificates it holds, as
/// libpq does: adding them to the built-in roots would accept a certificate from any public CA.
/// An empty input gives an empty store, and input that holds no certificate is refused, because
/// `pem_slice_iter` yields nothing for it and every handshake would fail without naming the input.
async fn root_cert_store(
    root: Option<&crate::net::tls::CertificateInput>,
) -> Result<RootCertStore, Error> {
    let Some(ca) = root else {
        return Ok(import_root_certs());
    };

    let data = ca.data().await?;
    let mut store = RootCertStore::empty();
    let mut added = 0usize;

    for result in CertificateDer::pem_slice_iter(&data) {
        let Ok(cert) = result else {
            return Err(Error::Tls(format!("Invalid certificate {ca}").into()));
        };

        store.add(cert).map_err(|err| Error::Tls(err.into()))?;
        added += 1;
    }

    if added == 0 && !data.iter().all(u8::is_ascii_whitespace) {
        return Err(Error::Tls(format!("No certificate found in {ca}").into()));
    }

    Ok(store)
}

#[cfg(all(feature = "webpki-roots", not(feature = "rustls-native-certs")))]
fn import_root_certs() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

#[cfg(feature = "rustls-native-certs")]
fn import_root_certs() -> RootCertStore {
    let mut root_cert_store = RootCertStore::empty();

    let load_results = rustls_native_certs::load_native_certs();
    for e in load_results.errors {
        log::warn!("Error loading native certificates: {e:?}");
    }
    for cert in load_results.certs {
        if let Err(e) = root_cert_store.add(cert) {
            log::warn!("rustls failed to parse native certificate: {e:?}");
        }
    }

    root_cert_store
}

// Not currently used but allows for a "tls-rustls-no-roots" feature.
#[cfg(not(any(feature = "rustls-native-certs", feature = "webpki-roots")))]
fn import_root_certs() -> RootCertStore {
    RootCertStore::empty()
}

#[derive(Debug)]
struct DummyTlsVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for DummyTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub struct NoHostnameTlsVerifier {
    verifier: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for NoHostnameTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self.verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(TlsError::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            res => res,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}
#[cfg(all(test, feature = "_tls-rustls-ring-webpki"))]
mod exclusive_root_tests {
    use super::*;
    use crate::net::tls::CertificateInput;

    // Two self-signed certificates, for the trust-store tests only.
    const CA_A: &str = "-----BEGIN CERTIFICATE-----\nMIIDAjCCAeqgAwIBAgIUC2yl3UmpqaiPbRPW6cYDudJqO7cwDQYJKoZIhvcNAQEL\nBQAwGTEXMBUGA1UEAwwOc3FseC10ZXN0LWNhLTEwHhcNMjYxMTI3MDg1MTI0WhcN\nMzYxMTI0MDg1MTI0WjAZMRcwFQYDVQQDDA5zcWx4LXRlc3QtY2EtMTCCASIwDQYJ\nKoZIhvcNAQEBBQADggEPADCCAQoCggEBALU1ME00bOX20WVlUSbMO/EkcmToBhNN\nwZeejxMBCSe+lWyZRd35qtR0wjiAIw9/29eQ+RlbDCz+Ur3kpOJ+f6P4of0zk1Dg\n5561/f9QgVIsJ1mO7Ldy/juq5SWV4/82TE4k+gvMoEHRuMutVET1tsyX+9ia9B9z\nZeRT8b0fRsyEeUQZZqEzbFXhxB15Yc/ScXSxp+aZEibMydUsAM8N/+zzxeYKFUTD\nCSuVOtxCNdDcgSF21RrVTafEOKX8MU9C1WH0mO7K1YVi3ms1bkmIrBagm2ldM9Fb\nxcsK2dYozmWRxRXIu0umH2j06kRH3NUrkZv+ehUozZOC5PPvckkIcT8CAwEAAaNC\nMEAwHQYDVR0OBBYEFKm40mqfkLJLWaBAMzJ1aMoRuC85MA8GA1UdEwEB/wQFMAMB\nAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQAhmOwHf6kUZc4L\nznzOSNrV0pDs9vx/oYvR53PgCFT14QPAcAC1bp3ZLUnZmlzXcYK/Wt+pcgyMXhxk\nEM1LzmvvutK6auiSDfQ0jPnvAtSDbpD6winZ6BdnjxmH5DnV0Hody3gILnbxg4Qh\ncxgn3IsjrAm9BLdssoO8WgNM9tvwBqcGkhByQm6OoFi5CAHeBh1XAdK/XdM/AyvL\n4QcB9zWLd57RLltz4Brbmh8twhksE51/gi2CzfzQ10rffEhsfEDyXALJ/KIBtJLA\nH8n3JMrggTzkQc8Y1TepkeevpeZ9cXXBDFWPvvd4os2fCxnc9oLvn9dLIX51I066\n1cOckJhQ\n-----END CERTIFICATE-----";
    const CA_B: &str = "-----BEGIN CERTIFICATE-----\nMIIDAjCCAeqgAwIBAgIUSw5EoL3n8Xx0a8u1YHtrh3JrKNkwDQYJKoZIhvcNAQEL\nBQAwGTEXMBUGA1UEAwwOc3FseC10ZXN0LWNhLTIwHhcNMjYxMTI3MDg1MTI1WhcN\nMzYxMTI0MDg1MTI1WjAZMRcwFQYDVQQDDA5zcWx4LXRlc3QtY2EtMjCCASIwDQYJ\nKoZIhvcNAQEBBQADggEPADCCAQoCggEBALacNkNHSwqSgquVXyiwTgN/Ps5zAiOi\nI9+ze/mSdeUHloBhsRh8AShC14V1yr4PUufXGOEnmihQAiuE3rYiGt3mkXecRMXe\n5rwQNNYA04kaLXXFWSrMErtE9WRVk1vnnVHyhg7ieVtj92+NqYx6uYWmf7RkcA+6\n9S9cXuzjuzHMqG4qUvC2qFPJjLrJETMkgVEXkPyflwDyRkyAuig5K1tnqWsYt1wr\nK9a1pIpi2sBjrvUBBVIYkbOKac6RTUyx91+ELQPjj/HZM+Z3WbkEECbvV4SbuF7C\nmVrvtZNievG2X7/gbWJ6QfqKvfIJ+pTK0nK3r7nfW3cWXik32D0y9isCAwEAAaNC\nMEAwHQYDVR0OBBYEFJ8PSXoDC5QaS6XU3AwLq/vjM6wFMA8GA1UdEwEB/wQFMAMB\nAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQClHE5ixzZy9nh7\na8laOznmud6JzJ3ni/HprNnQCguU25SAFmueh93ZW5izBpA2S1ViwaFS9bR4C2fY\ni83iISmbGX1iXn6YDQuTa4BWPXbf9invw0fK2ASu5W8IF6m85j9A4faDBmhSyXmR\nq6bswWDoOtYNUaojDXUOysjQIYzmy5zhiNvrzaHrvBH5s+4s/MzkPonOqTX5fLjn\ngCGliRK2GizeaRUmPgI4oPtCZFWhR4qGm45jl906AQQyFlFJKSOVhLjjeUo6jROu\n4MJG7V1rgTs2mI8gCwKUOBYplXfX2gh4lnF+pzz73Z4AXTKg4aEVdN5v94m09OcA\nBjZVB0yH\n-----END CERTIFICATE-----";

    /// No new dev-dependency (`tokio`'s `macros` feature is off in this
    /// crate): a current-thread runtime built by hand runs each case.
    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
            .block_on(f)
    }

    fn bundle() -> CertificateInput {
        CertificateInput::Inline(format!("{CA_A}\n{CA_B}\n").into_bytes())
    }

    /// THE PROPERTY: a supplied bundle is the WHOLE store.
    ///
    /// The length check alone would pass on a store that happened to hold two
    /// ambient roots and the bundle were ignored, so the second half asserts
    /// directly that no root from the real public set is present — this is as
    /// close as an offline test can come to "a publicly-rooted chain for the
    /// configured hostname is refused": the root is not in the store, so no
    /// chain to it can verify.
    #[test]
    fn a_supplied_bundle_is_the_whole_store() {
        let store = block_on(root_cert_store(Some(&bundle()))).unwrap();
        assert_eq!(
            store.roots.len(),
            2,
            "the store must hold exactly the bundle's two certificates"
        );

        for ambient in webpki_roots::TLS_SERVER_ROOTS.iter() {
            assert!(
                !store
                    .roots
                    .iter()
                    .any(|present| present.subject == ambient.subject),
                "an ambient public root is present in a store built from a supplied bundle"
            );
        }
    }

    /// The control: no bundle means the ambient roots, exactly as today. The
    /// `> 2` half is what makes the test above RED rather than trivially true
    /// in a build with no ambient roots at all.
    #[test]
    fn with_no_bundle_the_ambient_roots_remain() {
        let store = block_on(root_cert_store(None)).unwrap();
        assert_eq!(store.roots.len(), import_root_certs().roots.len());
        assert!(
            store.roots.len() > 2,
            "this build must carry ambient roots for the bundle test to be meaningful"
        );
    }

    /// Fail-closed: a valid-but-empty bundle is an EMPTY store, never a quiet
    /// fallback to the public roots.
    #[test]
    fn an_empty_bundle_is_an_empty_store() {
        let empty = CertificateInput::Inline(Vec::new());
        let store = block_on(root_cert_store(Some(&empty))).unwrap();
        assert_eq!(store.roots.len(), 0);
    }

    /// A bundle that is NOT PEM AT ALL yields no certificate items from
    /// `pem_slice_iter` — it does not error. Without an explicit arm it would
    /// build an EMPTY store and every handshake would fail with no diagnostic
    /// naming the file, so it is refused by name instead.
    #[test]
    fn a_bundle_with_no_certificate_is_refused() {
        let garbage = CertificateInput::Inline(b"not a certificate\n".to_vec());
        let error = block_on(root_cert_store(Some(&garbage))).unwrap_err();
        let rendered = format!("{error}");
        assert!(
            rendered.contains("No certificate found"),
            "a bundle holding no certificate must be refused naming the input, got: {rendered}"
        );
    }

    /// A PEM-SHAPED but invalid body is refused by the parser, and the arm
    /// says which certificate failed.
    #[test]
    fn a_pem_shaped_invalid_certificate_is_refused() {
        let broken = CertificateInput::Inline(
            b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n".to_vec(),
        );
        let error = block_on(root_cert_store(Some(&broken))).unwrap_err();
        let rendered = format!("{error}");
        assert!(
            rendered.contains("Invalid certificate"),
            "a PEM-shaped invalid certificate must be refused naming it, got: {rendered}"
        );
    }
}
