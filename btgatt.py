"""
btgatt — host-side client library for the QNAP `btgatt` BLE provisioning server.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct

from bleak import BleakScanner, BleakClient
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# --- GATT identifiers (from the btgatt source: internal/service/proxy.go) ---
SVC_PROXY = "09fc95c0-c111-11e3-9904-0002a5d5c52a"   # custom proxy service
CH_PROXY = "11fac9e0-c111-11e3-9246-0002a5d5c52a"     # request (write) + response (notify)
CH_AUTH = "11fac9e1-c111-11e3-9246-0002a5d5c52a"      # handshake (write + read)

# Default advertised-name fragments. btgatt advertises "<model>_<hostname>",
# e.g. "TS-233_NAS52B971". Override with --name on the CLI or NAME= in code.
DEFAULT_NAME_MATCHES = ("TS-233", "NAS52B971")

PROTO_VERSION = 3                      # v3 secure-connection protocol
DIR_CLIENT_TO_SERVER = 1
DIR_SERVER_TO_CLIENT = 2

# These mirror the server's chunking. The declared MTU only needs to be a value
# the server accepts (>= handshakeMinMTU 160 is NOT required here; 150 works for
# the request path). Keep the per-chunk payload a little under it.
DECLARED_MTU = 150
CHUNK = 140


# --------------------------------------------------------------------------- #
# Crypto primitives — standard constructions, matched to the Go server.
# --------------------------------------------------------------------------- #
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Standard HKDF-SHA256. Empty salt is treated as 32 zero bytes (RFC 5869)."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    h = hmac.new(key, b"", hashlib.sha256)
    for p in parts:
        h.update(p)
    return h.digest()


def _nonce(direction: int, counter: int) -> bytes:
    return struct.pack(">I", direction) + struct.pack(">Q", counter)


def seal(session_key: bytes, direction: int, counter: int, plaintext: bytes) -> bytes:
    """AES-256-GCM seal. Wire = nonce(12) || ciphertext || tag(16); AAD = version byte."""
    nonce = _nonce(direction, counter)
    ct = AESGCM(session_key).encrypt(nonce, plaintext, bytes([PROTO_VERSION]))
    return nonce + ct


def open_(session_key: bytes, wire: bytes) -> bytes:
    """Inverse of seal(); nonce is the first 12 bytes of the wire frame."""
    return AESGCM(session_key).decrypt(wire[:12], wire[12:], bytes([PROTO_VERSION]))

class HandshakeError(RuntimeError):
    pass


class BtgattSession:
    """One connected session to a btgatt peripheral. Use as an async context manager."""

    def __init__(self, device, name_matches=DEFAULT_NAME_MATCHES, verbose=True):
        self._device = device
        self._name_matches = name_matches
        self._verbose = verbose
        self._client = None
        self._session_key = None
        self._verify_tag = None
        self._tx_counter = 0       # GCM nonce counter; the server refuses reuse
        self._notifying = False
        self.identity_pin = None   # idPub from the server hello (hex)
        self._rx = {}              # count-byte -> chunk bytes
        self._rx_event = asyncio.Event()

    def _log(self, *a):
        if self._verbose:
            print(*a, flush=True)

    # -- discovery ----------------------------------------------------------- #
    @classmethod
    async def find_device(cls, name_matches=DEFAULT_NAME_MATCHES, timeout=12):
        return await BleakScanner.find_device_by_filter(
            lambda d, adv: bool(adv.local_name or d.name)
            and any(m in (adv.local_name or d.name) for m in name_matches),
            timeout=timeout,
        )

    # -- lifecycle ----------------------------------------------------------- #
    async def __aenter__(self):
        self._client = BleakClient(self._device, timeout=20)
        await self._client.__aenter__()
        self._log("connected; mtu_size =", self._client.mtu_size)
        return self

    async def __aexit__(self, *exc):
        if self._client:
            await self._client.__aexit__(*exc)

    def _on_notify(self, _char, data):
        b = bytes(data)
        if b:
            self._rx[b[0]] = b[1:]   # first byte is the sequence count
            self._rx_event.set()

    # -- handshake ----------------------------------------------------------- #
    async def handshake(self):
        """Run the v3 handshake on CH_AUTH; derive the session key; verify the server."""
        await self._client.start_notify(CH_PROXY, self._on_notify)
        self._notifying = True

        priv = X25519PrivateKey.generate()
        pub_c = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        nonce_c = os.urandom(16)

        hello = bytes([PROTO_VERSION]) + nonce_c + pub_c      # 1 + 16 + 32 = 49
        assert len(hello) == 49
        await self._client.write_gatt_char(CH_AUTH, hello, response=True)

        srv = bytes(await self._client.read_gatt_char(CH_AUTH))
        self._log(f"server hello: {len(srv)} bytes, version {srv[0]}, status {srv[1]}")
        if srv[0] != PROTO_VERSION or srv[1] != 0:
            raise HandshakeError(f"handshake rejected (version={srv[0]} status={srv[1]})")

        nonce_s = srv[2:18]
        pub_s = srv[18:50]
        id_pub = srv[50:82]
        confirm = srv[114:146]

        shared = priv.exchange(X25519PublicKey.from_public_bytes(pub_s))
        sk = hkdf_sha256(shared, nonce_c + nonce_s, b"btgatt-v3-session", 32)
        if hmac_sha256(sk, b"btgatt-v3-confirm", pub_c, pub_s) != confirm:
            raise HandshakeError("confirm tag mismatch — session-key disagreement")

        self._session_key = sk
        self._verify_tag = hmac_sha256(sk, b"btgatt-v3-verify", pub_c, pub_s)
        self.identity_pin = id_pub.hex()
        self._log("handshake OK; server confirm verified; identity pin:", self.identity_pin)
        return self

    # -- request/response ---------------------------------------------------- #
    async def request(self, req: dict, timeout=60.0) -> dict:
        """Send one proxied HTTP request and return the decrypted JSON response.

        `req` is the ProxyCmdReq dict (urlPath/method/postData/... ). The verifyID
        is filled in automatically from the handshake's verify tag.
        """
        if self._session_key is None:
            raise HandshakeError("call handshake() before request()")

        if not self._notifying:
            await self._client.start_notify(CH_PROXY, self._on_notify)
            self._notifying = True

        req = dict(req)
        req["verifyID"] = base64.b64encode(self._verify_tag).decode()
        plaintext = json.dumps(req, separators=(",", ":")).encode()

        counter = self._tx_counter
        self._tx_counter += 1
        wire = seal(self._session_key, DIR_CLIENT_TO_SERVER, counter, plaintext)
        b64 = base64.b64encode(wire)
        total = len(b64)
        nchunks = (total + CHUNK - 1) // CHUNK
        mode = req.get("mode")
        target = req.get("urlPath") or req.get("checkURL") or ""
        self._log(
            f"request {mode + ' ' if mode else ''}{req.get('method') or 'GET'} {target} "
            f"(counter {counter}) -> sealed {len(wire)}B, base64 {total}B, {nchunks} chunk(s)"
        )

        # header packet: [0][mtu:2BE][chunks:2BE][totalSize:2BE]
        header = bytes([0]) + struct.pack(">H", DECLARED_MTU) + struct.pack(">H", nchunks) + struct.pack(">H", total)
        await self._client.write_gatt_char(CH_PROXY, header, response=True)
        idx = 1
        for off in range(0, total, CHUNK):
            await self._client.write_gatt_char(CH_PROXY, bytes([idx]) + b64[off:off + CHUNK], response=True)
            idx += 1

        self._rx.clear()
        deadline = asyncio.get_event_loop().time() + timeout
        result = None
        while asyncio.get_event_loop().time() < deadline:
            try:
                await asyncio.wait_for(self._rx_event.wait(), timeout=1.5)
            except asyncio.TimeoutError:
                pass
            self._rx_event.clear()
            if not self._rx:
                continue
            buf = b"".join(self._rx[k] for k in sorted(self._rx))
            try:
                result = open_(self._session_key, base64.b64decode(buf))
                break
            except Exception:
                continue

        if result is None:
            raise RuntimeError(f"no decryptable response (collected {len(self._rx)} chunk(s))")

        try:
            return json.loads(result)
        except Exception:
            return {"responseCode": None, "body": result.decode("utf-8", "replace")}


async def connect(name_matches=DEFAULT_NAME_MATCHES, verbose=True, scan_timeout=12) -> BtgattSession:
    dev = await BtgattSession.find_device(name_matches, timeout=scan_timeout)
    if not dev:
        raise RuntimeError("btgatt peripheral not found (is the dongle up and btgatt running as root?)")
    session = BtgattSession(dev, name_matches=name_matches, verbose=verbose)
    await session.__aenter__()
    await session.handshake()
    return session
