#!/usr/bin/env python3
"""
validate_crypto.py — prove this client's crypto matches the btgatt server.
    python validate_crypto.py
"""

import base64

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from btgatt import hkdf_sha256, hmac_sha256, seal, DIR_CLIENT_TO_SERVER

# Fixed inputs used by the Go VectorsV3 generator.
PRIV_C = b"\x01" * 32
PUB_S = bytes.fromhex("ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59")
NONCE_C = bytes(range(16))
NONCE_S = bytes(range(16, 32))

EXPECTED = {
    "PubC": "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209",
    "Shared": "2ed76ab549b1e73c031eb49c9448f0798aea81b698279a0c3dc3e49fbfc4b953",
    "SessionKey": "f82a1bf694812293a25a938a0b0116294e7cca8e84e9234bd9fe2059e61f716e",
    "Confirm": "10d11bf36afbf6f39b435ca91fbfb8c4579b412e635d06cb79950db62923d707",
    "VerifyTag": "9a442a61cb0eeda832634e93b765fc305bde3ca352342890373e9d94e5196dd3",
}
EXPECTED_WIRE = (
    "0000000100000000000000005da60b60d3e954d85cd39d6678a4f195e7583a13861888f15438de27"
    "f0eca88865b085c0520d501db823b2a40ee26f431dfb1e4b5b3386906e1f42014f616f0ab30cd23c0"
    "d624e1c4658a1ed57d473bc06073bafa720833af24304288bbc8f345851a43b9b0a6024e67ca6b35b"
    "f6bd91910aa2330c65380e4865467002524258df2068c71236c6750c5160"
)


def main():
    priv_c = X25519PrivateKey.from_private_bytes(PRIV_C)
    pub_c = priv_c.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = priv_c.exchange(X25519PublicKey.from_public_bytes(PUB_S))
    sk = hkdf_sha256(shared, NONCE_C + NONCE_S, b"btgatt-v3-session", 32)
    confirm = hmac_sha256(sk, b"btgatt-v3-confirm", pub_c, PUB_S)
    vtag = hmac_sha256(sk, b"btgatt-v3-verify", pub_c, PUB_S)

    pt = (
        b'{"verifyID":"' + base64.b64encode(vtag)
        + b'","urlPath":"cgi-bin/authLogin.cgi","method":"GET","needHeader":1}'
    )
    wire = seal(sk, DIR_CLIENT_TO_SERVER, 0, pt)

    got = {
        "PubC": pub_c.hex(),
        "Shared": shared.hex(),
        "SessionKey": sk.hex(),
        "Confirm": confirm.hex(),
        "VerifyTag": vtag.hex(),
    }

    all_ok = True
    for k, want in EXPECTED.items():
        ok = got[k] == want
        all_ok &= ok
        print(f"{'OK ' if ok else 'BAD'} {k}: {got[k]}")
    wok = wire.hex() == EXPECTED_WIRE
    all_ok &= wok
    print(f"{'OK ' if wok else 'BAD'} Wire(seal): {wire.hex()[:48]}…")

    print("\nALL VECTORS MATCH" if all_ok else "\nMISMATCH — client crypto diverged from the server")
    raise SystemExit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
