# apple-xar Crate Changelog

<!-- next-header -->

## Unreleased

Released on ReleaseDate.

* The `FileType` enum has been removed and `File`'s `file_type`
  field is now a `String`. This change was made due to the `xml-rs`
  upgrade and our inability to figure out how to get XML element values
  to deserialize as enums.
* MSRV 1.81 -> 1.94.1.
* `bzip2` 0.4 -> 0.6.
* `cryptographic-message-syntax` 0.27 -> 0.28.
* `scroll` 0.12 -> 0.13.
* `serde-xml-rs` 0.6. -> 0.8.
* `x509-certificate` 0.24 -> 0.25.
* `xml-rs` 0.8 -> 1.0.

## 0.20.0

Released on 2024-11-29.

## 0.19.0

Released on 2024-11-03.

* Added `id` field to `Ea` struct. (#155)
* `base64` 0.21 -> 0.22.
* `cryptographic-message-syntax` 0.26 -> 0.27.
* `reqwest` 0.11 -> 0.12.
* `x509-certificate` 0.23 -> 0.24.

## 0.18.0

Released on 2024-01-17.

* scroll 0.11 -> 0.12.

## 0.17.0

Released on 2023-11-17.

## 0.16.0

Released on 2023-11-15.

* Added the `signing` feature which controls whether Cryptographic
  Message Syntax based signing support is available. The feature -
  enabled by default - can be disabled to disable the `bcder`,
  `cryptographic-message-syntax`, `rand`, `reqwest`, and `signature`
  crates to significantly slim down the dependency tree. (#15)

## 0.15.0

Released on 2023-11-09.

* cryptographic-message-syntax 0.25 -> 0.26.
* x509-certificate 0.22 -> 0.23.

## 0.14.0

Released on 2023-11-06.

* Minimum supported Rust version is now 1.70.
* cryptographic-message-syntax 0.20 -> 0.25.
* signature 1.6 -> 2.0.
* x509-certificate 0.17 -> 0.22.

## 0.13.0

Released on 2022-12-21.

* Cargo.toml now defines patch version for all dependencies.

## 0.12.0

Released on 2022-12-18.

* `FileChecksum` now deserializes UPPERCASE string variants without
  error. (#51)

## 0.11.0

Released on 2022-10-02.
