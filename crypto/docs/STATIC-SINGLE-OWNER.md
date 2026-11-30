# Canonical static archive and runtime ownership (GmSSL vcpkg migration)

**Status:** Draft; exact-HEAD CI is required. This document describes source and
link ownership, not a claim that platform and runtime gates already passed.

| Owner | Slate target | Physical archive | Purpose |
| --- | --- | --- | --- |
| `qigao/salts-base` ASN1 | `Salts::ASN1` | `libasn1.a` / `asn1.lib` | One BER/DER/OID, TLV and owned Value Tree implementation |
| `crypto/` | `salts_crypto` | shared library and import library where required | First-party TLS/CipherBIO facade, SHA/Ed448 and certificate format helpers |
| `qigao/vcpkg-cache` | `GmSSL::GmSSL` | **separate** `libgmssl.a` / `gmssl.lib` | Native TLS/TLCP and GmSSL algorithm provider, including source-pinned extensions |

Monocypher remains independently owned as `vendor/monocypher/` and Reed
GF(256) FEC as `vendor/reed/`. Neither is merged into the Crypto archive.
The original 170-file GmSSL source mirror is **not** in the SaltsCNet tree.
Fifteen original extension inputs under `crypto/gmssl-extensions/` keep
immutable source-blob hashes, while the vcpkg port compiles them exactly once.

The GmSSL port is pinned through `vcpkg.json`, `vcpkg-configuration.json`
and the shared `setup-vcpkg-cache` action; the migration's current version
is **GmSSL 3.2.0#44**, as recorded by the GmSSL registry baseline and
`crypto/gmssl-extensions/source-lock.json`.
The port restores the previously qualified RFC 5746 TLS12/TLS13
range secure-hello guard without admitting TLS13-only/TLCP renegotiation.

## Slate ownership and SDK graph

The root imports the SaltsBase Core package and the required static archives.
Crypto links GmSSL privately from the selected vcpkg triplet. CNet links the
Crypto shared library and consumes its opaque TLS APIs. The installed
`salts_crypto` package carries the public ASN.1 link inputs. GmSSL stays
internal to Crypto.

## Production CNet and plugin evidence

The formal Slate tests `saltscore.two_cnet_plugins` and
`saltscore.cnet_crypto_m6_two_plugin_shared_owner` exercise independent
plugin loads against a shared owner. The latter uses the test-only static
Crypto fixture. Run the repository's `tests` preset with the matching
compiler and platform.

The older `crypto/tools/audit_static_crypto.py` driver targets the retired
split Crypto/ASN1 SDK layout. It is not installed or used by the unified
SaltsCNet graph. Current ownership qualification uses the production CNet
and static Crypto fixture tests described above.

**Release gates:** exact-HEAD Linux/Windows/macOS/Android builds, real TLS1.2,
TLS1.3, TLS12/13 range, CA/SAN, mTLS, ShangMi/TLCP, X.509 and digest tests,
sanitizers and the real cross-DSO ownership tests. No installer/consumer/probe
CI project is added. PR #149 remains Draft until all mandatory gates pass.
