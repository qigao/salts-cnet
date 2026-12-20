# Packet processing in 0.1.32

The 0.1.31 release predates the reusable AES-CTR stream and HMAC reset
interfaces. A local build of the feature branch once reported the same
version as the release. Use the 0.1.32 SDK as a unit and rebuild dependent
SDKs that record the SaltsCNet archive digest. The existing
`crypto_primitives_test` covers split updates, reset and exhaustion.

The shared setup exports `VCPKG_ROOT` and leaves the host's PATH intact.
`slate exec vcpkg-sync` now uses that tool directly. CI snapshots
`qigao/vcpkg-cache` master once for the matrix and records the resolved
commit in the SDK manifest. No per-triplet Release lock is needed.

# TLS version negotiation in 0.1.31

The SDK uses GmSSL 3.2.0#47 from qigao/vcpkg-cache (52688a3).
TLS 1.3 servers ignore unrecognized ClientHello version offers, including
Chrome GREASE values, while enforcing the configured protocol range.
When a range client negotiates TLS 1.2, it consumes buffered certificate
data before waiting for another read event. The GmSSL version-range and
client dispatch contracts exercise both cases.

# TLS 1.3 session ticket compatibility

- Authenticated OpenSSL and FreeSWITCH peers can send a valid NewSessionTicket that exceeds GmSSL's local 512-byte session buffer. The GmSSL port preserves the established connection and discards the oversized ticket. Its capacity contract covers the boundary.
- The SDK prepare job takes the current vcpkg-cache default branch into one build snapshot. The native matrix shares that snapshot, and the SDK manifest records the actual source for verification.

# Linked Slate SDKs

- The Linux source build of the WebSocket UTF-8 and KCP fault tests and
  the DTLS C++ header check could fail to resolve `libsalts.so` while
  linking the in-tree CNet shared library. These executables declare
  `salts` as a build dependency. The exported CNet package references the
  corresponding published Base packages through `install.packageDeps`.

# Root CMake and Media dependency isolation

- The old SaltsBase 0.1.7 SDK previously selected by `.env` called
  `find_dependency(JPEG)` and `find_dependency(libyuv)` unconditionally. A CNet
  configure can therefore fail in JPEG discovery even though CNet never uses
  Media. Adding a global dependency search prefix makes that discovery succeed
  but does not repair the ownership error. The SaltsBase source package config
  in commit `fe1e96c` already removes those global lookups.
- CNet now resolves only its directly used GmSSL, c-ares and KCP packages from
  the selected vcpkg triplet. Reed resolves its SIMDe headers from that same
  installation. Keep Media's JPEG/libyuv discovery out of this consumer.
- Local verification uses an independent SaltsBase installation at
  `C:/projects/cpp/turbonet/salts-base/build/local-sdk-0.1.7-fe1e96c`, produced
  through SaltsBase's existing configure/build/install presets. This is a local
  qualification SDK, not a published release or a consumer fallback. The
  original released SDK and both repositories' `.env` files were unchanged
  during that qualification. Set `SALTS_BASE_ROOT` in the verification process and configure with
  `cmake --fresh --preset llvm-mingw-x64-release-user -DBUILD_TESTS=ON`.
  Release preparation now selects the published SaltsBase 0.1.8 SDK. Its
  manifest, CI source, Windows LLVM-MinGW archive size and SHA-256 were verified;
  the original TAR was restored through the existing CI download/extraction
  entry. `build/release-0.1.12/base-sdk-receipt.json` records its root and digest.
  Only `SALTS_BASE_VERSION` and `SALTS_BASE_ROOT` changed in local `.env`;
  the corresponding repository CI variable is 0.1.8. The old SDK is preserved.
- The fresh configure's JSON command trace has zero JPEG/libyuv package
  lookups, and its new cache has no JPEG/libyuv entries. Evidence:
  `build/cmake-cleanup-no-media-fixed-trace.jsonl` and
  `build/cmake-cleanup-no-media-check.log`. The earlier failed released-SDK
  configure remains in `build/cmake-cleanup-baseline-configure.log`.
- The complete CNet build also passes with that local SDK. Its DLL import
  table contains neither JPEG nor libyuv
  (`build/cmake-cleanup-no-media-imports.log`). The complete formal CTest run
  passes 103/103 in 262.83 seconds (`build/cmake-cleanup-no-media-ctest.log`).
  Other target platforms were not executed in this local verification.
- Before the SDK change, the cleanup preserved all 299 compilation commands,
  both SDK export files and all 103 CTest registrations, commands and properties
  (`build/cmake-cleanup-generation-check.log`). The extra SCTP consumer project
  was unused and referenced the missing `dtls_records.c`; the root-owned native
  DTLS/Go suite remains registered. No independent validation project is added.

# SaltsCNet package identity and release validation

- The root project and installed package are `SaltsCNet`, with configuration
  and export files under `lib/cmake/SaltsCNet`. Consumers migrate
  `find_package(SaltsCore ...)` to `find_package(SaltsCNet ...)`. All imported
  targets keep the `Salts::` namespace and their existing names.
- A local shared build cache was reconfigured with `BUILD_TESTS=OFF` while
  stale CTest registrations and test executables remained. The resulting
  Windows loader error was a missing `cnet_test_tls_memory_snapshot` export
  from the tests-disabled CNet DLL, not a missing SaltsBase SDK symbol. Use a
  task-owned worktree and the same formal presets/SDK for release validation
  so unrelated reconfiguration cannot replace the DLL during the run.
- CI run `43391486509` failed GCC's resumed intermediate-expiry case at
  `NotAfter + 1.000s`; the server handshake finished within 5 ms. The verifier
  uses C `time()`, which glibc documents as sharing the coarse realtime clock:
  https://www.sourceware.org/glibc/manual/2.38/html_node/Getting-the-Time.html.
  A stale second at this boundary is consistent with the observed acceptance;
  the log does not prove the exact verifier clock sample. The Go fixture now
  waits until `NotAfter + 2s`, crossing a complete expired second while the
  native handshake is already in flight. All expiry/index, no-READY/data and
  prompt-rejection assertions remain unchanged. TLS code is unchanged.
- The renamed package passed local LLVM-MinGW configure/build, the focused
  resumption test, all 103 formal CTest cases (248.52 s), and installation.
  CI run `43394647730` at `a29cea5465b5423e512cb63a17d5e76b84f2fdad`
  passed all ten profiles: six POSIX native profiles with 104 tests each,
  two Windows profiles with 103 each, and two Android cross-build/install/
  16 KiB alignment profiles without device execution. The original SDK TARs
  were published as v0.1.12 with their manifest and SHA256SUMS; uploaded bytes
  were checked against GitHub's asset sizes/digests before publication.
- For `llvm-mingw-x64-release-user`, set
  `LLVM_MINGW_X64_INSTALL_PREFIX`, not only `INSTALL_PREFIX`: the user-preset
  environment replaces the latter with the former. A missing x64 value yielded
  an empty CMAKE_INSTALL_PREFIX during local validation, so installation wrote
  `/bin`, `/lib`, `/include` and `/share` on the current Windows drive. The
  corrected install used an explicit task stage and passed. Local `.env` now
  supplies the proper x64 input, and `.env.example` documents both presets.
  Existing root directories were present before this task; their files were
  preserved because a pre-install snapshot was unavailable. The affected-file
  list is `build/release-0.1.12/unintended-root-install-manifest.txt`; the local
  validation receipt and corrected stage manifest are beside it.

# Crypto backend encapsulation review (2026-11-17)

- Load only the existing nonsecret `.env` build inputs into the parent process.
  The selected vcpkg-cache checkout is exactly v0.1.3; fresh configuration
  resolves SaltsBase 0.1.8 and GmSSL from the selected LLVM-MinGW triplet.
  No upstream selectors or SDK contents were changed. The complete
  `native-release-user` configure/build and all 103 formal CTest cases pass
  (276.50 seconds). Logs are `build/review-upstream-{configure,build,ctest}.log`.
- HIGH: `PRIVATE GmSSL::GmSSL` on a static Crypto library still produces
  `$<LINK_ONLY:GmSSL::GmSSL>` in the installed target interface. The package
  config imports only Threads, leaving both that backend target and external
  SaltsBase targets unresolved unless a consumer loads them beforehand.
  Resolve the SDK's required link closure internally from the existing selected
  roots; downstream applications must only use the Salts public targets/API.
- HIGH: the freshly built Windows `cnet.dll` exports backend names including
  `gmssl_secure_clear`, `digest_init` and `sm2_sign`. A private link dependency
  does not itself seal the runtime ABI. Evidence is the real COFF export table
  in `build/review-upstream-exports.log`; existing owner audits do not reject
  these public exports. An explicit public export boundary and an assertion in
  the existing owner suite are needed, retaining all required CNet/Crypto APIs.
- The 53 public module headers contain no includes of GmSSL, libecc or
  Monocypher. The SDK export set contains no standalone libecc/Monocypher
  targets or their build macros. The checked CNet DLL has no renamed Monocypher
  or libecc prefix exports; their archives contain COFF exclude-symbols
  directives. This is Windows LLVM-MinGW evidence, not cross-platform ABI
  qualification. Monocypher currently belongs to the private CNet source owner.
- HTTPS credentials already admit RSA and EC P-256 identities with PKCS#8
  private keys. STANDARD supports TLS 1.2 ECDHE-RSA/ECDHE-ECDSA and TLS 1.3
  RSA-PSS/ECDSA handshake signatures; RSA-PSS-signed certificates remain outside
  the published contract. This review ran the formal TLS suite, not an HTTP
  application interoperability test. MySQL's standalone SHA-1 use still needs
  a public Crypto facade before its direct GmSSL header can be removed.

# JOSE primitives in Salts::Crypto (2026-11-17)

- CHttp's private JOSE adapter has moved into Crypto's existing shared library.
  The public key and symmetric headers contain no provider types. CHttp can
  retain its JWT/JWE algorithms while linking only Salts::Crypto.
- GmSSL and libecc both define native SHA-2 names with incompatible context
  layouts. Adding libecc SHA-256/384/512 without renaming those entry points
  would allow the linker to bind one implementation to the other's context.
  Compile the private archive with `salts_private_libecc_` hash names and pass
  the archive's complete feature definitions to every curve adapter; those
  definitions also determine libecc structure layout. Do not use the exported
  `salts_crypto_` prefix for backend hash names.
- The formal `crypto_primitives_test` verifies MD5/SHA golden digests, HMAC,
  PBKDF2, NIST GCM authentication, RFC 3394 key wrap, RFC 8032 Ed25519, the four
  JOSE ECDSA curves, copied keys, RSA PKCS1/PSS and OAEP rejection. Its focused
  CTest run and the existing Ed448/C++ header tests passed (3/3). Full platform
  qualification belongs to the matching release's producer CI.

# General Crypto API expansion (2026-11-17)

- The 0.1.14 source candidate adds opaque SHA-1/256/384/512 Digest/HMAC
  streams, generic HKDF extract/expand, unpadded AES-CBC and AES-CTR, explicit
  RSA-PSS salt lengths/OAEP labels, SPKI/PKCS8 DER/PEM export and bounded
  encrypted PKCS8 import/export. Existing signature defaults remain unchanged.
  Native backend targets/types/symbols remain private; no public API stubs,
  DES/MD2, replacement provider or independent validation project were added.
- Stream handles have exclusive mutation and bounded native state; invalid
  arguments preserve active state, final/provider failure closes admission,
  and destroy wipes storage. Mutable overlapping spans are rejected. RSA CRT
  tuples are copied only after validation and wiped on destruction; n/e/d-only
  keys still support operations but cannot export a complete private PKCS8.
- The selected GmSSL archive exports no RSA key generator, AES-CCM or AES-CMAC.
  Its PBES2 encoder only admits SM3/SM4. The explicit SHA256/AES256 PKCS8
  profile uses existing DER primitives, PBKDF2 and AES, with no failed-provider
  fallback. Import admits existing OpenSSL 8-byte salts, export uses 16; work
  is bounded by a caller-supplied iteration ceiling. Padding errors release no
  key, and facade-owned plaintext/derived keys are wiped.
- The formal `crypto_primitives_test` now has 20 cases. It covers RFC5869,
  NIST AES128/192/256 CBC/CTR, identical buffers/counter exhaustion, stream
  state/alias rejection, canonical private PEM matching the independent
  existing fixture, all supported EC/Ed key kinds, PSS/OAEP parameters and
  encrypted PKCS8 failures. The new encrypted test fixture was generated from
  the existing public test RSA key with OpenSSL `pkcs8 -topk8 -v2 aes-256-cbc
  -v2prf hmacWithSHA256 -iter 10000 -passout pass:crypto-fixture`.
- Load the existing nonsecret `.env` build inputs into the parent process,
  then run `cmake --fresh --preset native-release-user`,
  `cmake --build --preset native-release-user`,
  `./cmake/WithVs.cmd ctest --preset native-release-user --output-on-failure
  --output-junit ctest-crypto-expansion.xml`, and
  `cmake --build --preset install-native-release-user`. Windows LLVM-MinGW's
  complete formal graph passes 101/101 (265.82 seconds), and install passes.
  Logs: `build/crypto-expansion-{configure,build,focused,ctest,install}.log`.
  A real Crypto DLL export inspection admits the new APIs and finds all 316
  exported names within the public namespaces (`build/crypto-expansion-exports.log`).
  Other platforms, sanitizers and a new published SDK were not qualified here.
- Final review also covered HMAC creation with a NULL key and SIZE_MAX length:
  it rejects the invalid span and clears the output handle without mistaking
  that NULL span for an aliased allocation. After that admission-only fix, the
  complete build, the affected 20-case primitives CTest (372 assertions) and
  install were repeated successfully; the 101-case run above preceded it.
- TurboDB's MySQL auth now uses the public digest API and clears temporary
  password-derived buffers. Its full LLVM-MinGW build, 92 non-E2E formal CTests
  and install pass against this explicitly selected local 0.1.14 stage. This is
  source-candidate integration evidence, not qualification of published 0.1.13.

# SaltsCNet 0.1.15 release preparation

- Remote v0.1.14 already qualifies commit `1640e94`; its tag/assets are immutable.
  The additional Crypto APIs and single-project guidance are prepared as 0.1.15,
  with the root CMake version and vcpkg manifest version synchronized.
- The existing ten-profile CI remains the producer. Android's existing ELF
  alignment step now checks both CNet and the separately distributed Crypto
  shared library. Publication uses only original SDK TARs from one successful
  exact-source producer, plus its manifest and SHA256SUMS, as in 0.1.14.

# KCP public exhaustion contract (2026-11-18)

- Expose the existing terminal-state queries and additive transmission-limit
  setters without changing configuration layouts. Defaults remain 20; idle
  sessions do not fail merely because no application traffic is present.
- Authenticated client hello retries are bounded by the same selected limit;
  peer input after exhaustion cannot restart the handshake or admit DATA.
- Plain/authenticated packet sessions use the terminal result independently of
  tagged-send policy. Close only the failed generation and settle admitted tags
  before its actual UDP writes drain and the slot becomes reusable.
- `cnet_kcp_fault_test` deterministically injects all eight loss/reorder/duplicate
  combinations and clock wrap, data exhaustion and unanswered authentication.
  Existing policy cases cover real UDP tagged/untagged timeout and slot reuse.
- The full native-release-user build, all 102 CTests (263.62 seconds) and install
  passed. Logs: build/fill-kcp-{configure,build,full-ctest,install}.log.

# Crypto PEM scratch on bounded stacks (2026-11-21)

- File-based trust and TLCP role validation previously placed a 64 KiB
  certificate scratch array on the caller stack. The Windows LLVM-MinGW debug
  frame for the trust loader was 65,656 bytes, so a 64 KiB coroutine stack
  could fail during stack probing before a small certificate was decoded.
- Both paths now own a bounded 64 KiB heap scratch allocation for the duration
  of PEM decoding, clear and release it on every exit, and return `ENOMEM` on
  allocation failure. The 64 KiB certificate limit and successful behavior are
  unchanged. Resulting debug frames are 120 bytes for trust loading and 168
  bytes for TLCP role validation.
- The private formal test loads the real PEM fixture and verifies the scratch
  allocation is recorded and fully released. The complete
  `native-release-user` build and focused `saltscore.gmssl_tls_io_abi` CTest
  pass; the corresponding debug CTest also passes. LLDB observes `pem_read`
  receiving output in a heap memory region distinct from the stack.

# TLS system-root provider admission (2026-11-21)

- GmSSL aborted an entire concatenated system-root bundle when an early root
  used a provider-unsupported public key (the Windows store included RSA-1024
  roots), so a later matching RSA-2048 DigiCert anchor was never reached. This
  presented as Flowie TLS/WSS verification failure even though the server chain
  and hostname were valid.
- The private policy in `crypto_x509_policy.h` now classifies one bounded DER
  certificate as malformed, structurally valid but provider-unsupported, or
  admitted. It covers the TLS certificate families actually supported here:
  RSA 2048..4096, P-256, P-384 and SM2, with matching certificate-signature
  admission. This is only parser/key admission; chain, hostname, validity,
  usage and trust validation remain at their existing enforcement boundaries.
- System-owned trust sources on Windows, macOS, Android and PEM-bundle systems
  skip only provider-unsupported roots and still fail malformed input or an
  empty admitted set. Explicit CA files, CA paths and in-memory roots fail fast
  with `ENOTSUP` instead of silently weakening caller policy. A formal mixed
  fixture places an unsupported RSA-1024 root before an admitted RSA-2048 root
  and verifies that system loading retains the latter.
- The final CMake `native-release-user` graph built successfully and all 102
  CTests passed in 300.62 seconds. With the resulting DLL staged temporarily in
  Flowie, EMQX TCP/TLS/WS/WSS and TLS request-response all passed. HiveMQ DNS
  resolution failed before TCP/TLS on this machine. Flowie's original DLL and
  all temporary runtime DLLs were restored or removed after validation.

## Slate SDK and CI migration

- SaltsBase 0.1.12 supplies the Core package metadata. TinyTest, NativeIO,
  Coroutine, ASN.1, URI and SIMD use archives from that release. LLVM-MinGW
  and Android toolchains stage the C++ runtime from the Base SDK so both
  runtime declarations refer to the same files.
- Slate 0.1.20 invokes archivers with response files. Use GNU `ar` with GCC
  and `llvm-ar` with Apple Clang. GCC's `gcc-ar` wrapper and Apple's system
  `ar` rejected these files in hosted qualification.
- The staged SDK includes the Base headers and public link inputs used by
  the five package exports. The release assembler opens every archive and
  checks its manifests and referenced paths. Published profile names and
  qualification-only sanitizer profiles stay the same.
- MSVC test builds need the TinyTest unused-parameter diagnostic suppression
  and `advapi32` for the GmSSL static random provider. On Windows x64,
  LLVM-MinGW and MSVC each passed all 102 test targets. Both toolchains
  built and installed the Release SDK using SaltsBase 0.1.12 and
  vcpkg-cache 0.1.9.
- On MSVC ARM64, SIMDe's SSE fence needs the C11 memory-order declarations.
  The Reed integration includes `<stdatomic.h>` before the SIMDe SSE header.
- The encrypted-credential Go suite uses its own 300 s timeout. The
  previous 150 s budget expired during the maximum-iteration fixtures
  in the Windows qualification. The completed run exercised those fixtures.

## SaltsBase package imports

- The initial `slates/SaltsBase.json` used SaltsBase 0.1.12, which provided
  the Core manifest and six additional static archives used by SaltsCNet.
  CNet owns the c-ares and KCP imports, Crypto owns GmSSL, and Reed owns SIMDe.
- A Windows x64 LLVM-MinGW trial imported all seven Base targets through
  producer manifests and passed the Release build, SDK installation, and
  seven focused plugin, ASN.1, and KCP tests. In Slate 0.1.20, a static
  package flattens its link closure. For targeted SaltsCNet installation,
  NativeIO's external declaration needs dev mappings for Coroutine and
  Core, and ASN.1's needs mappings for SIMD and Core. The pinned upstream
  release must supply the manifests before switching the build to them.

- SaltsBase 0.1.14 publishes all seven manifests. Slate 0.1.21 rejects
  `install.exportTarget` and exports library metadata from `install`.
  Import the installed packages directly and keep the TinyTest wrapper for
  the MSVC compile option. Slate serializes a shared library's own public
  link usage, so CNet and Crypto retain their Base link inputs in that
  usage. With those inputs, individual `cnet` and `salts_crypto` installs
  on Windows x64 LLVM-MinGW resolve their own headers, libraries and DLLs.
- Use `slate exec vcpkg-sync` to resolve and restore the selected triplet
  and `slate exec salts-base-sync` to verify and install a published Base
  profile. The Base command shares the release manifest checks with CI.
  The Windows x64 LLVM-MinGW and MSVC release archives restored successfully
  with SaltsBase 0.1.14 and vcpkg-cache 0.1.9. Both toolchains built the
  Release graph, installed the five SDK exports, and passed all 102 Slate
  tests using the published Slate 0.1.21 CLI.

- Release run 46638904433 failed before the MSVC x64 build when the
  per-runner Slate CLI download received HTTP 618. The preparation job now
  downloads the exact Slate release with GitHub CLI, checks its published
  SHA-256 sums, and sends the archives with the prepared SDK inputs.

## DTLS client test fixtures

- If every private DTLS client case fails at fixture setup, run
  `slate test --preset tests --filter crypto.algorithms.dtls_handshake`
  with the matching compiler and platform. The Go driver generates the DER
  certificate and keys in a temporary directory and passes their paths to
  the native child. A bare invocation now reports the missing variable and
  exits before running the cases. On Windows x64, both LLVM-MinGW and MSVC
  passed all nine Slate tests selected by `--filter dtls`.

## Slate package provider migration

- GmSSL and KCP in vcpkg-cache 0.1.9 have installed file lists. Slate uses
  those lists to locate headers and libraries for their selected triplets.
  GmSSL keeps its compile definitions and system link requirements in the
  Crypto module. c-ares uses `libcares.pc`, and SIMDe uses its file list.
- Slate 0.1.24 records upstream SaltsBase package names and exact versions
  with `install.packageDeps`. Import those producer manifests alongside the
  SaltsCNet SDK. The release assembler checks their version against the
  manifest used for CI qualification.
- On Windows x64, both LLVM-MinGW and MSVC built the Release graph and
  installed all five SDK packages with SaltsBase 0.1.14 and vcpkg-cache 0.1.9.
  The `tests` and `tests-msvc` presets each passed all 102 tests.
  The `debug-mingw` graph selects both GmSSL and KCP from the triplet's
  `debug/lib` directory.

- Slate 0.1.25 rejects the old `package` field in module manifests. Use
  `provider.root: "$vcpkg"` and `provider.port` for installed ports, and
  `provider.path` for a producer's installed `pkg.json`. Imported usage
  comes from the package. The test-only `saltsbase_tinytest` wrapper applies
  `/wd4100` on MSVC and publicly depends on the TinyTest import.
- With the published Slate 0.1.25 CLI, Windows x64 LLVM-MinGW and MSVC
  each passed all 102 tests and installed all five SDK manifests. The
  exported manifests omit the legacy `kind` field.

## SaltsBase 0.1.17 coroutine packaging

[SaltsCNet CI run 47086737857](https://github.com/qigao/salts-cnet/actions/runs/47086737857)
restored the Base SDK, then failed graph loading on the missing
`share/slate/coroutine/pkg.json`. Base 0.1.17 ships the coroutine headers and
implementation in the `salts` library. Remove that separate package import and
link interop tests against their existing `salts` dependency. Qualification
uses the existing SaltsCNet SDK CI matrix.
