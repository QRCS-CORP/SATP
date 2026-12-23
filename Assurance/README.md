# SATP public core assurance

**Scope:** public native SATP protocol library with pinned external QSC. The qualification evidence covers checked framing, credential lifecycle, protected records, connection allocation and cryptographic reference/vector checks.

## Execution

```sh
bash Assurance/Runners/run_linux.sh /absolute/path/to/QSC
```

The runner executes Release RCS and AES-GCM configurations and writes logs and SHA-256 source manifests beneath `build/assurance/`. For platform-specific runs use CMake directly as shown in the root README. Optional OpenSSL comparisons run only when OpenSSL development headers are available; missing OpenSSL targets must be recorded as excluded rather than counted passed.

The native `Source/Test/Live` harness is opt-in and Linux-only because the listener binds the fixed port/wildcard address; it is not part of ordinary CI.

## Core assurance contents

1. `satp_native`: 12 named regression groups (credentials, framing, local protected records, allocation, diagnostics).
2. `satp_public_core_assurance`: five checked-framing rejection/agreement groups.
3. `satp_public_rcs_source_vectors`: frozen known outputs taken from pinned QSC self-tests. These fixed source vectors establish agreement with the pinned implementation's known outputs.
4. `satp_public_openssl_aes_gcm_reference`: optional AES-GCM comparisons against OpenSSL EVP. This is an assurance-only dependency.
5. Optional `SATPAssuranceFuzz`: Clang libFuzzer packet-header target (not an ordinary CTest target).

See [Release Gates](RELEASE_GATES.md) and [Evidence](Evidence/README.md).

## Integrated qualification

The [QPA-SATP-04 record](QPA-SATP-04.md) identifies the four successful Linux/Windows hosted jobs, profile-specific evidence and CodeQL workflow execution status. [QPA-SATP-01](QPA-SATP-01.md) records six successful direct native Linux profiles and the build corrections. The native Visual Studio solution passed all twelve named groups for both cipher profiles.
