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

Links:
- [github](https://github.com/aneoconsulting/tf-provider)
- [crates](https://crates.io/crates/tf-provider)
- [docs](https://docs.rs/tf-provider/)
