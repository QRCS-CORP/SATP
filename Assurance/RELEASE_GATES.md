# SATP public core assurance gates

**Status: Development research baseline; commercial release not authorized by these tests.**

| Area | Evidence and open acceptance criteria |
|---|---|
| Source and license | All released core source and original QRCS-PREL notice present. External QSC source pinned independently; release artifact digest recorded. |
| Native API | Capacity-bounded checked frames, credential/packet regression and local RCS/AES-GCM profiles tested on selected Linux configurations. Legacy pointer-only APIs still require caller preconditions. |
| Cryptography | OpenSSL AES-GCM comparison is independent implementation evidence; RCS frozen vectors are from QSC source, not independent external cryptanalysis. Formal source-to-spec review and target timing review open. |
| Live communications | Earlier native IPv4/IPv6 loopback qualification exists for the preceding exact cumulative source; an independent, clean public live run must be recorded before release claim. |
| Trust and recovery | Trusted monotonic counter, secure key custody, physical power interruption and rollback recovery remain deployment-dependent and unqualified in this public package. |
| Platforms | Linux x86-64 GCC/Clang selected profiles executed for this snapshot. Windows/MSVC, ARM64, cross-host, target-ISA qualification open. |
| Licensing | Evaluation-only QRCS-PREL. No commercial distribution or production approval implied. |

Release gate is open pending separate evidence for independent review, supported platforms, provider trust assumptions and final source-version acceptance.
