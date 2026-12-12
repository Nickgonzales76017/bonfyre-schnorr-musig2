#!/bin/sh
# BonfyreSchnorr: BIP340 single signatures plus a full 2-of-3 MuSig2
# ceremony — key aggregation with canonical order, deterministic nonces,
# partial signing, combination, and verification against the aggregate
# key — with tamper and misuse negatives. All crypto from the vendored
# libsecp256k1; nothing simulated.
set -eu
sg=${1:?bonfyre-schnorr required}
case "$sg" in /*) ;; *) sg="$(pwd)/$sg" ;; esac
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bonfyre-sg-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
fail() { echo "schnorr: FAIL: $1" >&2; exit 1; }
j() { python3 -c 'import sys,json; print(json.load(sys.stdin)'"$1"')'; }
msg='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
printf 'release bounties' >"$tmp/stmt.txt"

# Single Schnorr round trip, plus file-digest signing.
p1=$("$sg" keygen --key-file "$tmp/k1" | j "['pubkey']")
[ "${#p1}" = 66 ] || fail 'pubkey shape wrong'
[ "$("$sg" pubkey --key-file "$tmp/k1" | j "['pubkey']")" = "$p1" ] || fail 'pubkey unstable'
if "$sg" keygen --key-file "$tmp/k1" >/dev/null 2>&1; then fail 'key overwrite accepted'; fi
sig=$("$sg" sign --key-file "$tmp/k1" --msg "$msg" | j "['sig']")
[ "${#sig}" = 128 ] || fail 'sig shape wrong'
xo=$(python3 -c "print('$p1'[2:])")
"$sg" verify --pubkey "$xo" --msg "$msg" --sig "$sig" | grep -q '"verified":true' || fail 'good sig rejected'
if "$sg" verify --pubkey "$xo" --msg "$msg" --sig "$sig" >/dev/null 2>&1; then :; else fail 'verify exit wrong'; fi
bad=$(printf '%s' "$sig" | sed 's/.$/0/'); [ "$bad" != "$sig" ] || bad=$(printf '%s' "$sig" | sed 's/.$/1/')
"$sg" verify --pubkey "$xo" --msg "$msg" --sig "$bad" | grep -q '"verified":false' || fail 'tampered sig accepted'
sigf=$("$sg" sign --key-file "$tmp/k1" --file "$tmp/stmt.txt" | j "['sig']")
[ "${#sigf}" = 128 ] || fail 'file sig shape wrong'

# MuSig2: three keys, aggregate, two signers complete the ceremony.
p2=$("$sg" keygen --key-file "$tmp/k2" | j "['pubkey']")
p3=$("$sg" keygen --key-file "$tmp/k3" | j "['pubkey']")
aggout=$("$sg" musig-keyagg --pubkeys "$p1,$p2,$p3") || fail 'keyagg failed'
agg=$(printf '%s' "$aggout" | j "['aggkey']")
[ "${#agg}" = 64 ] || fail 'aggkey shape wrong'
# A 2-of-3 signing set: signers 1 and 3 aggregate their own key.
agg2=$("$sg" musig-keyagg --pubkeys "$p1,$p3" | j "['aggkey']")
n1=$("$sg" musig-nonce --key-file "$tmp/k1" --counter 1 --msg "$msg" --pubkeys "$p1,$p3" | j "['pubnonce']")
n3=$("$sg" musig-nonce --key-file "$tmp/k3" --counter 1 --msg "$msg" --pubkeys "$p1,$p3" | j "['pubnonce']")
[ "${#n1}" = 132 ] && [ "${#n3}" = 132 ] || fail 'nonce shape wrong'
# Deterministic: same call, same nonce.
[ "$("$sg" musig-nonce --key-file "$tmp/k1" --counter 1 --msg "$msg" --pubkeys "$p1,$p3" | j "['pubnonce']")" = "$n1" ] || fail 'nonce unstable'
s1=$("$sg" musig-sign --key-file "$tmp/k1" --counter 1 --msg "$msg" --pubkeys "$p1,$p3" --nonces "$n1,$n3" | j "['partial']")
s3=$("$sg" musig-sign --key-file "$tmp/k3" --counter 1 --msg "$msg" --pubkeys "$p1,$p3" --nonces "$n1,$n3" | j "['partial']")
[ "${#s1}" = 64 ] && [ "${#s3}" = 64 ] || fail 'partial shape wrong'
full=$("$sg" musig-combine --msg "$msg" --pubkeys "$p1,$p3" --nonces "$n1,$n3" --partials "$s1,$s3" | j "['sig']")
[ "${#full}" = 128 ] || fail 'combined shape wrong'
"$sg" verify --pubkey "$agg2" --msg "$msg" --sig "$full" | grep -q '"verified":true' || fail 'aggregate rejected'
# Negatives: tampered partial, wrong message, wrong key set.
bads=$(printf '%s' "$s1" | sed 's/.$/0/'); [ "$bads" != "$s1" ] || bads=$(printf '%s' "$s1" | sed 's/.$/1/')
fullbad=$("$sg" musig-combine --msg "$msg" --pubkeys "$p1,$p3" --nonces "$n1,$n3" --partials "$bads,$s3" | j "['sig']")
"$sg" verify --pubkey "$agg2" --msg "$msg" --sig "$fullbad" | grep -q '"verified":false' || fail 'tampered aggregate accepted'
msg2='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
"$sg" verify --pubkey "$agg2" --msg "$msg2" --sig "$full" | grep -q '"verified":false' || fail 'wrong message accepted'
"$sg" verify --pubkey "$agg" --msg "$msg" --sig "$full" | grep -q '"verified":false' || fail 'wrong key set accepted'
echo "schnorr: PASS (singles, 2-of-3 musig ceremony, negatives)"
