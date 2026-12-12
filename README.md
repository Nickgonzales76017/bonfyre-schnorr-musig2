# Bonfyre Schnorr MuSig2

[![ci](https://github.com/Nickgonzales76017/bonfyre-schnorr-musig2/actions/workflows/ci.yml/badge.svg)](https://github.com/Nickgonzales76017/bonfyre-schnorr-musig2/actions/workflows/ci.yml)

Schnorr and MuSig2 multisignature implementation over secp256k1, covering single-party signing and multi-party ceremonies with fail-closed negative tests.

## Build and test

```bash
cd cmd/BonfyreSchnorr
make
./tests/smoke.sh ./bonfyre-schnorr
```

CI runs on every push (see badge above).

CI runs on a macOS runner because the vendored `libsecp256k1.a` is an arm64 macOS archive. A Linux path needs a source build of secp256k1.

## Third-party code

- Vendored secp256k1 (`vendor/secp256k1-20261209/secp256k1-0.8.0`) remains under its original MIT licensing; the upstream text is included at `vendor/secp256k1-20261209/secp256k1-0.8.0/COPYING`.
- `lib/libbonfyre/src/bf_sha256.c` is bundled source used by this slice.
- Project-authored code in this repository is MIT-licensed (see LICENSE).

## Provenance

Maintained as a standalone project and extracted from a larger personal codebase so it can be built, tested, and reused independently.
