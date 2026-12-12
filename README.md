# Bonfyre Schnorr MuSig2

[![ci](https://github.com/Nickgonzales76017/bonfyre-schnorr-musig2/actions/workflows/ci.yml/badge.svg)](https://github.com/Nickgonzales76017/bonfyre-schnorr-musig2/actions/workflows/ci.yml)

Schnorr and MuSig2 multisignature implementation over secp256k1, covering single-party signing and multi-party ceremonies with fail-closed negative tests.

## Build and test

```bash
cd cmd/BonfyreSchnorr
make
./tests/smoke.sh ./bonfyre-schnorr
```

Verified standalone on macOS (arm64) as of December 2026. CI wiring in progress.

## Third-party code

- Vendored secp256k1 (`vendor/secp256k1-20261209/secp256k1-0.8.0`) remains under its original MIT licensing; the upstream text is included at `vendor/secp256k1-20261209/secp256k1-0.8.0/COPYING`.
- `lib/libbonfyre/src/bf_sha256.c` is bundled source used by this slice.
- Project-authored code in this repository is MIT-licensed (see LICENSE).

## Provenance

Maintained as a standalone project and extracted from a larger personal codebase so it can be built, tested, and reused independently.
