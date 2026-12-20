# Salts CNet

[![CI](https://github.com/qigao/salts-cnet/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/qigao/salts-cnet/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Networking, TLS/DTLS and cryptography for the Salts C ecosystem.**

## Features and modules

| Module | Responsibility |
| --- | --- |
| [CNet](cnet/) | TCP, UDP, IPC, WebSocket, DNS and connection management |
| [Crypto](crypto/README.md) | Cryptographic provider integration and TLS/DTLS |
| [SCTP](sctp/README.md) | SCTP association, reliability and DTLS integration |

The root [Slate project](slate.json) builds, tests and installs Crypto, CNet
and SCTP. Each module owns its targets and test registrations.

SaltsCNet 0.1.15 adds public streaming Digest/HMAC, HKDF, AES-CBC/CTR,
RSA-PSS salt/OAEP label controls, DER/PEM key export and bounded encrypted
PKCS8 import/export. See the [Crypto API contracts](crypto/README.md#general-primitives-and-key-lifecycle).
The `salts_crypto` target keeps backend targets and types private.

SaltsCNet 0.1.32 adds reusable AES-CTR streams and keyed HMAC reset for
packet processing. Use the matching headers and shared library together.
See [the streaming API](crypto/include/crypto/symmetric.h) for buffer ownership,
counter limits and reset semantics.

KCP transmission exhaustion is observable through `cnet_kcp_terminal_status` and
`cnet_secure_kcp_terminal_status`. The additive `set_dead_link` entry points
configure a positive transmission limit before admission/start; packet endpoints
configure future sessions while no session is live. Configuration struct layouts
remain unchanged, and the default remains 20 transmissions. Authenticated client
handshakes also stop after the final hello's retry interval. Idle sessions without
outstanding work do not expire. Failed sessions return `SALTS_ETIMEDOUT`; an
endpoint settles tags and drains real UDP writes before recycling that generation.
The existing CNet policy suite and `cnet_kcp_fault_test` cover the contract,
including controlled loss/reorder/duplicates and 32-bit clock wrap. Applications
using the new entry points need the matching released SDK selected in `.env`;
rollback selects the preceding SDK and removes calls to these additive functions.

## Quick start

```sh
git clone https://github.com/qigao/salts-cnet.git
cd salts-cnet
```

Start with [.env.example](.env.example), restore ABI-matched upstream SDKs and
follow [Build and test](#build-and-test). Slate reads the project-root .env.
Process environment values take precedence.

## Salts ecosystem

- [SaltsBase](https://github.com/qigao/salts-base): native primitives, NativeIO, parsers and foundational utilities.
- [CMeta](https://github.com/qigao/cmeta): reflection, components, CFlow and containers.
- [Salts CNet](https://github.com/qigao/salts-cnet): networking, TLS/DTLS and cryptography.
- [SaltsUtils](https://github.com/qigao/salts-utils): templates, IDL/Schema, DataBind and language bindings.

This repository was renamed from `salts-core`. Native socket operations
belong to SaltsBase NativeIO. CNet owns connection and protocol policy.

## Upstream dependency versions

The default SaltsBase SDK is `0.1.17`. Copy the settings from
[.env.example](.env.example) to your local `.env`. Point
`VCPKG_CACHE_REPOSITORY_ROOT` at a clean checkout of
[vcpkg-cache master](https://github.com/qigao/vcpkg-cache/tree/master).
Choose `SALTS_BASE_PLATFORM` from the
[SaltsBase release](https://github.com/qigao/salts-base/releases/tag/v0.1.17)
and `VCPKG_TARGET_TRIPLET` from [Platforms.json](slates/Platforms.json).
Both SDKs must match the build's OS, architecture, and compiler ABI.

Set `VCPKG_ROOT` to the Microsoft vcpkg directory prepared with the checkout's
`vcpkg-scripts-revision.txt` and `vcpkg-tool-version.txt`. The sync command
uses this executable directly. Set `VCPKG_INSTALLED_DIR` to a fresh install
prefix for the selected triplet. A local `VCPKG_BINARY_SOURCES` files cache can
reuse matching ABI packages. Missing packages build from source.
Set up the target compiler and triplet, and authenticate GitHub CLI for the
SaltsBase release query. Run from the project root.

```sh
slate exec vcpkg-sync
slate exec salts-base-sync
```

Set `SALTS_BASE_ROOT` to the path printed by `salts-base-sync`. The SaltsBase
tool requires PowerShell 7 and Python. It checks the producer's CI result,
size, and SHA-256 before unpacking to a new version-specific directory.
For an SDK already installed by this tool, keep its reported path.
The [CI prepare job](.github/workflows/ci.yml) checks out the current
vcpkg-cache `master` branch once and shares that source snapshot with every
matrix job. Each job installs the ports for its target and records the
vcpkg-cache source commit in its SDK manifest. Manual CI inputs can select
a compatible SaltsBase release.

## Dependencies and ownership

Each library SDK producer publishes its Slate-generated
`share/slate/<target>/pkg.json` with the development files. Consumers import
that manifest through `libraries`, `provider.path`, or a remote provider
with a pinned URL and SHA-256 digest, then use the target name in `deps`.
The producer manifest owns the SDK include, link, and runtime paths.

The build imports the installed Core, NativeIO, ASN.1, SIMD and URI
`pkg.json` files directly. Core supplies the coroutine headers and symbols
through the `salts` package. TinyTest uses `provider.path`, and its
test-only wrapper supplies the MSVC warning option. Crypto, CNet and Reed
declare GmSSL, c-ares, KCP and SIMDe with `provider.root` and `provider.port`.
Slate resolves those ports from the SDK selected for the toolchain's triplet.

CNet, Crypto and SCTP use `install.packageDeps` to record the names and
exact versions of their SaltsBase dependencies. Consumers import the required
Base and CNet manifests from their respective SDK prefixes. This gives both
SDKs one source for each Base runtime and allows CNet to publish the same
toolchain profiles downstream CI uses, including MSVC, GCC and Clang TSAN.
To use the earlier self-contained SDK, select its matching package manifests,
Slate CLI and SaltsBase SDK together.

`salts_crypto` privately links GmSSL and libecc. SCTP's wire and session
libraries are provider-independent. `cnet_sctp_dtls` composes the session
with CNet. See [Crypto coverage](crypto/docs/SHANGMI-COVERAGE.md) for qualified
protocol profiles.

## Build and test

Use [Slate 0.1.25](https://github.com/qigao/slates-build/releases/tag/v0.1.25),
Ninja and pkgconf. Native interoperability tests use Go 1.26.10 or newer.
The encrypted-credential fixture uses Python with `cryptography==46.0.3`.

For Windows x64 LLVM-MinGW, run from the repository root:

```sh
slate build --preset release --platform windows-x64 --compiler llvm-mingw
slate test --preset tests --platform windows-x64 --compiler llvm-mingw
slate run --preset release --platform windows-x64 --compiler llvm-mingw --target cnet_sctp_wire_example
slate install --preset release --platform windows-x64 --compiler llvm-mingw --components runtime,dev --prefix out/stage \
  --targets cnet salts_crypto cnet_sctp_wire cnet_sctp_session cnet_sctp_dtls
```

Windows ARM64 uses `--platform windows-arm64` with its own SDKs. MSVC uses
`release-msvc` and `tests-msvc` with `--compiler msvc` and `VSDEVCMD_BAT`.
On Linux and macOS select the platform and compiler that produced the SDK.
Android uses `--compiler clang` with `android-x64` or `android-arm64`
and `ANDROID_NDK_TOOLCHAIN_DIR`.

Run `slate test --preset tests --filter crypto.algorithms.dtls_handshake`
with the matching platform and compiler to exercise the private DTLS client
cases. The Go driver generates the DER certificate and key fixtures and passes
their paths to `crypto_dtls_client_cases_test` for that run.

Native CI builds the full graph and runs the formal Slate suite. Linux x64
runs `asan-ubsan` with the ordinary Clang Base SDK and `tsan` with the
instrumented Base SDK. Android cross-builds both targets and verifies that
the installed ELF LOAD segments have at least 16 KiB alignment. See the
[qualification matrix](.github/ci/sdk-matrix.json) for the exact profiles.
Sanitizer SDKs are qualification artifacts.

## Consume the installed SDK

Release archives export `cnet`, `salts_crypto`, `cnet_sctp_wire`,
`cnet_sctp_session`, and `cnet_sctp_dtls`. Import an installed target from
`share/slate/<target>/pkg.json` through `libraries` or `provider.path`.
In `slate.json` `libraries`, also import the SaltsBase packages listed in
the SaltsCNet manifests' `dependencyVersions`, using the named versions
and the same target ABI.

```json
{
  "name": "cnet",
  "provider": {
    "path": "${envPath:SALTS_CNET_ROOT}/share/slate/cnet/pkg.json"
  }
}
```

Declare `SALTS_CNET_ROOT` in the consumer's `slate.json` environment list and
set it to the SDK prefix. Add `cnet` to the consuming target's dependencies.
Slate resolves the SaltsCNet library files relative to the archive and sources
the referenced Base headers, link inputs and runtime files from SaltsBase.

To roll back, select the preceding SaltsCNet release and its matching upstream
SDKs in separate installation directories.

## WebSocket SIMD measurements

CNet uses SaltsBase's public `<simd.h>` to scan complete
16-byte ASCII runs during strict UTF-8 validation. Pending continuation bytes,
non-ASCII sequences and short tails retain the strict state machine. Loads stay
inside the borrowed payload; no padding, ownership change, allocation, new ISA
requirement or public API is introduced. Reed-Solomon's existing SIMDe kernel
is retained rather than replaced with per-operation abstraction calls.

The formal `cnet/tests/websocket_utf8_test.c` covers alignment, block boundaries,
invalid scalar values, incomplete sequences, fragment state and protected page
ends. The optional `websocket_utf8_benchmark.c` measures the public send path
with a synchronous memory sink. It includes validation, framing and copy;
binary sends provide a same-copy control. It does not measure network throughput.

```powershell
slate test --preset benchmark --compiler llvm-mingw --filter saltscore_websocket_utf8_benchmark
```

Measured on Windows x64 (AMD Ryzen 9 7940HX), LLVM-MinGW Clang 23.1.4 Release,
SaltsBase 0.1.0 and
the locked v0.1.2 dependencies. Each case uses seven samples of approximately
16 MiB, with initialization and assertions outside timing. Baseline is the
scalar validator from `5f330f7`, with the same benchmark and dependencies.

| Payload | Scalar MiB/s | SIMD MiB/s | Change |
| --- | ---: | ---: | ---: |
| ASCII, 64 bytes | 1547.06 | 1832.26 | +18.4% |
| ASCII, 2048 bytes | 2740.83 | 3564.30 | +30.0% |
| ASCII, 65536 bytes | 2782.69 | 3557.09 | +27.8% |
| Mixed ASCII / three-byte UTF-8, 65536 bytes | 2055.83 | 2708.02 | +31.7% |
| Three-byte UTF-8 only, 65535 bytes | 1120.66 | 1053.90 | -6.0% |

The pure multi-byte case does not use the fast path and showed a decrease;
sample ranges overlap (scalar 13.956–15.090 ms, SIMD 14.204–16.076 ms).
The 64 KiB binary control measured 61198.84 / 59350.33 MiB/s. These observations
support ASCII-heavy workloads on this host, not a universal speedup or a claim
for other CPUs/platforms. Revert the ASCII block alone to roll back this
optimization; the dependency and public API contracts remain unchanged.

## Integration and rollback

This branch retains the module split while carrying forward the Crypto/CNet/
DTLS/SCTP changes through merged master `ffade4c280286e247ea67733432b6fd9226fb5e1`,
including #274/#275/#277 and their formal regression cases. Tests, fixtures and
registration move together; the independent Go peers require Go 1.26.10.
Shared fixtures retain one owner: Crypto owns direct TLS helpers and PKCS12
creation; CNet owns the independent protocol peers reused by policy tests.

Media/#197 is a reference-only draft in its separate branch. Its Frame V2/GPU
proposal is not integrated into this network SDK and has no release or device
qualification claim. Issues #188/#219/#276 retain their independent gates.

Rollback the repository split as a coordinated SDK/configuration change, with
separate installation prefixes. Do not restore removed modules beside their
SaltsBase owners or install parallel compatibility implementations.

## Contributing

Open an issue for bugs or design proposals. Keep pull requests focused and
include reproduction steps and relevant Slate test results. Follow
[AGENTS.md](AGENTS.md), keep tests with their owning module, and update API
documentation when behavior changes.

## License

First-party code is licensed under [Apache 2.0](LICENSE). Third-party code
retains its upstream licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
