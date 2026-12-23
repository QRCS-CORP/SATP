# SATP public core assurance

**Scope:** public SATP native library only, with external pinned QSC. Commercial SDK credential management, platform trust providers, ABI wrappers and private integration tests are intentionally excluded.

## Execution

```sh
bash Assurance/Runners/run_linux.sh /absolute/path/to/QSC
```

The runner executes Release RCS and AES-GCM configurations and writes logs and SHA-256 source manifests beneath `build/assurance/`. For platform-specific runs use CMake directly as shown in the root README. Optional OpenSSL comparisons run only when OpenSSL development headers are available; missing OpenSSL targets must be recorded as excluded rather than counted passed.

The native `Source/Test/Live` harness is opt-in and Linux-only because the listener binds the fixed port/wildcard address; it is not part of ordinary CI.

## Core assurance contents

1. `satp_native`: 12 named regression groups (credentials, framing, local protected records, allocation, diagnostics).
2. `satp_public_core_assurance`: five checked-framing rejection/agreement groups.
3. `satp_public_rcs_source_vectors`: frozen known outputs taken from pinned QSC self-tests. **Not independently sourced cryptographic proof.**
4. `satp_public_openssl_aes_gcm_reference`: optional AES-GCM comparisons against OpenSSL EVP. This is an assurance-only dependency.
5. Optional `SATPAssuranceFuzz`: Clang libFuzzer packet-header target (not an ordinary CTest target).

See [Release Gates](RELEASE_GATES.md) and [Evidence](Evidence/README.md).

## Current engineering repair record

See [QPA-SATP-01](QPA-SATP-01.md) for the six-profile native regression and current build corrections.
