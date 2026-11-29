# archivindex-warc

![GitHub last commit][last-commit-badge]
[![build][build-badge]][build]
[![codecov][codecov-badge]][codecov]
[![license][license-badge]][mit]
[![crates.io][crates-version-badge]][crates]
[![crates.io][crates-downloads-badge]][crates]
[![API Docs][docs-badge]][docs]

A Rust library for reading and writing WARC 1.0 and 1.1 files. It provides raw, grammar-checked, and
semantic record representations, with support for record-at-a-time gzip compression.

## Status

This project began as a fork of [Reza Akhavan][jedireza]'s [`warc` crate][warc-crate], which is [no
longer maintained][warc-unmaintained]. It now has a substantially different API and implementation,
including WARC 1.1 support, layered validation, semantic record builders, and record framing for
indexed access.

## Usage

Add the library to your project:

```toml
[dependencies]
archivindex-warc = "0.1"
```

Read an uncompressed archive with semantic validation:

```rust,no_run
use archivindex_warc::io::read::WarcReader;
use archivindex_warc::record::extension::NoExtension;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reader = WarcReader::from_path("archive.warc")?;
    for record in reader.iter_records::<NoExtension>().records() {
        let record = record?;
        println!("{} {}", record.type_name(), record.core().record_id);
    }
    Ok(())
}
```

Use `WarcReader::from_path_gzip` for gzip input; the library does not infer compression from a
filename. Use `iter_raw_records` to preserve records exactly as written, or `iter_untyped_records`
to check field grammars without enforcing record-type rules. Omit `.records()` to retain each
record's location for indexed access.

New records are built through `record::Record` and converted with `into_raw()` for
`io::write::WarcWriter`. See the [builder documentation][builders] and [examples](examples/).
`WarcWriter::from_path` appends to an existing file. Call `finish()` on a buffered writer to
report final write errors.

Readers buffer each selected record's complete body and reject header blocks larger than 1 MiB.
The `filter_*_records` methods inspect headers and skip unwanted bodies without buffering them.
Raw records preserve bytes; semantic rendering normalizes headers and checks supported digests.
Unsupported digest algorithms are preserved without verification.

## Features

| Feature                  | Purpose                                                           | Default |
| ------------------------ | ----------------------------------------------------------------- | ------- |
| `gzip`                   | Read gzip members and write one member per record                 | Yes     |
| `payload-identification` | Identify payload media types from their contents                  | No      |
| `serde`                  | Serialize supported values and convert typed `warc-fields` bodies | No      |
| `all-digests`            | Enable every supported digest algorithm                           | No      |

MD5, SHA-1, and SHA-2 computation is always available through the digest dependency's defaults.
Disabling this crate's default features removes gzip support.

## Repository

The workspace's supporting library crates live under [`crates`](crates/), and its command-line
applications under [`tools`](tools/). The [validator](validator/) is a separate
Rust project so that its dependency tree does not constrain the workspace.

The [digest crate](crates/archivindex-warc-digest/) handles labelled digests independently of WARC
records. The [revisit index](crates/archivindex-warc-revisit-index/) stores payload sources and
conditional-request state in SQLite.

The [linter](crates/archivindex-warc-linter/) checks WARC requirements and additional conventions,
including digests, capture relationships, and gzip framing. The
[WARC CLI](tools/archivindex-warc-cli/) exposes it through `lint`.

The [`archivindex-archiver` package](crates/archivindex-archiver/) captures HTTP exchanges into WARC
files. The [identifier crate](crates/archivindex-warc-identifier/) provides the versioned identity
scheme its records use.

## Development

The workspace requires Rust 1.100 or later. Its SQLite dependency can use a system library or
compile from source with the revisit index's `bundled` feature, as in the commands below. The
archiver's command-line tool lives under
[tools/archivindex-archiver-cli](tools/archivindex-archiver-cli/). Its optional `wreq` feature needs
a native BoringSSL toolchain; see
[the CLI notes](tools/archivindex-archiver-cli/README.md).

Stored HTTP message parsing and body extraction come from `archivindex-http`. HTTP clients,
redirects, retry policy, validators, and challenge handling come from `archivindex-http-client`
and `archivindex-http-client-challenge`. These crates are Git dependencies from the
[Archivindex repository](https://github.com/travisbrown/archivindex).
Use `archivindex_http::message` and `archivindex_http_client::reconstruct` in place of the former
`archivindex_warc::record::http` module and `http` feature.

Run the workspace tests and build its documentation with:

```console
cargo test --locked --workspace --features archivindex-warc-revisit-index/bundled
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps \
  --features archivindex-warc-revisit-index/bundled
```

The first iteration of the Archivindex project was [supported][archivindex-prototype-fund] by [the
Prototype Fund][prototype-fund].

## License

The `archivindex-warc` library and the `archivindex-warc-digest` crate it depends on are licensed
under the [MIT License][mit]; see [LICENSE][license] for the full text. Every other package in this
repository is licensed under the [GNU General Public License, version 3][gpl-3.0]; see the `LICENSE`
file in each package's directory for the full text.

[archivindex-prototype-fund]: https://www.prototypefund.de/en/projects/archivindex-builder
[build]: https://github.com/travisbrown/archivindex-warc/actions/workflows/ci.yml
[build-badge]: https://github.com/travisbrown/archivindex-warc/actions/workflows/ci.yml/badge.svg
[codecov]: https://codecov.io/gh/travisbrown/archivindex-warc
[codecov-badge]: https://codecov.io/gh/travisbrown/archivindex-warc/branch/main/graph/badge.svg
[crates]: https://crates.io/crates/archivindex-warc/
[crates-downloads-badge]: https://img.shields.io/crates/d/archivindex-warc
[crates-version-badge]: https://img.shields.io/crates/v/archivindex-warc.svg
[docs]: https://docs.rs/archivindex-warc/
[docs-badge]: https://docs.rs/archivindex-warc/badge.svg
[gpl-3.0]: https://www.gnu.org/licenses/gpl-3.0.html
[jedireza]: https://github.com/jedireza
[last-commit-badge]: https://img.shields.io/github/last-commit/travisbrown/archivindex-warc
[license]: LICENSE
[license-badge]: https://img.shields.io/badge/license-MIT-blue
[mit]: https://opensource.org/license/mit
[prototype-fund]: https://www.prototypefund.de/en/
[warc-crate]: https://crates.io/crates/warc/
[warc-unmaintained]: https://github.com/jedireza/warc/issues/54

## Original network protocols

The library supports the repeated `WARC-Protocol` fields from
[IIPC proposal 42](https://github.com/iipc/warc-specifications/issues/42), following the form
adopted by [Browsertrix](https://github.com/webrecorder/browsertrix-crawler/pull/715). This is an
extension, not a field defined by WARC 1.1. It is supported for both WARC versions on request,
response, resource, metadata, and revisit records. Each builder's `protocol()` method appends one
identifier; `protocols()` reads them in order. Unknown identifiers are preserved, but comma lists
are rejected.

These fields describe the original network message, independently of `Content-Type`, which still
specifies the stored block format. For example, an HTTP/2 message can be reconstructed as
`application/http; msgtype=response` with an HTTP/1.1 status line and `WARC-Protocol: h2`.
Another field can record an observed TLS version, such as `WARC-Protocol: tls/1.3`.
A writer must not infer a TLS version from an HTTPS URL. Request and response protocols can differ;
a revisit records the protocols of the current capture rather than copying the original's.

[builders]: https://docs.rs/archivindex-warc/latest/archivindex_warc/record/builder/
