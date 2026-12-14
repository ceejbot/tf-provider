# TF-PROVIDER

[![Crates.io License](https://img.shields.io/crates/l/tf-provider)](https://crates.io/crates/tf-provider)
[![Crates.io Version](https://img.shields.io/crates/v/tf-provider)](https://crates.io/crates/tf-provider)
[![docs.rs](https://img.shields.io/docsrs/tf-provider)](https://docs.rs/tf-provider/)
[![Build status](https://img.shields.io/github/check-runs/aneoconsulting/tf-provider/main)](https://github.com/aneoconsulting/tf-provider)



Terraform provider library

It enables to write your own TF provider that is supported by both Terraform and OpenTofu.

## Requirements

- Rust 1.88 or later.
- A C compiler. TLS uses [aws-lc-rs](https://github.com/aws/aws-lc-rs), which builds its cryptography from C source.
- On NetBSD, release 10 or later. aws-lc gets its entropy from `getentropy()`, which NetBSD 9 does not have, so a provider built for NetBSD 9 fails to link.

## Known limitations

- The provider does not authenticate Terraform. Connections use TLS with the provider's own certificate, but the provider accepts any client that can reach its port on `127.0.0.1`. Terraform's client certificate is a self-signed CA certificate, which rustls-webpki refuses as a client identity. Verifying it needs a custom certificate verifier, which is not written yet.

Links:
- [github](https://github.com/aneoconsulting/tf-provider)
- [crates](https://crates.io/crates/tf-provider)
- [docs](https://docs.rs/tf-provider/)
