# Security

`mlkem-ct-lab` is an **educational and research laboratory**, not a production cryptographic
library. Do **not** deploy `mlkem-ct` or any code under `c/` to protect real data.

- `c/kyberslash_vuln.c` is **intentionally vulnerable** (KyberSlash1/2 division by `3329` and
  early-exit comparison) to validate our assembly and dynamic taint detectors.
- For production FIPS 203 ML-KEM, use audited, formally verified, or widely deployed libraries
  such as `aws-lc` / `aws-lc-rs`, BoringSSL, OpenSSL 3.5+, or `libcrux`.
