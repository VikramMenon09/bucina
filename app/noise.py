"""Noise_IKpsk2_25519_AESGCM_SHA256 and the pairing code. No I/O. See docs/cloud-protocol.md."""
import base64
import hashlib
import hmac
import re
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NAME = b"Noise_IKpsk2_25519_AESGCM_SHA256"  # exactly 32 bytes, so Noise uses it unhashed as the first h
MAX_MESSAGE = 65535
TAG = 16
RESERVED_COUNTER = 2**64 - 1


class NoiseError(Exception):
    """The text is fixed and never contains keys, codes or message bytes."""


def _hmac(key, data):
    return hmac.digest(key, data, "sha256")


def _hkdf(ck, material, count):
    temp, out = _hmac(ck, material), [b""]
    for i in range(1, count + 1):
        out.append(_hmac(temp, out[-1] + bytes([i])))
    return out[1:]


def _nonce(counter):
    return bytes(4) + counter.to_bytes(8, "big")


def _private(raw):
    try:
        return X25519PrivateKey.from_private_bytes(raw)
    except ValueError:
        raise NoiseError("bad private key") from None


def _dh(private, public):
    try:
        # exchange() refuses an all-zero result, so low-order public keys fail here.
        return private.exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError:
        raise NoiseError("bad public key") from None


class _Handshake:
    def __init__(self, s, psk, prologue, e, step):
        if len(psk) != 32:
            raise NoiseError("bad psk")
        self._s, self._psk, self._step = _private(s), psk, step
        self._e = X25519PrivateKey.generate() if e is None else _private(e)
        self._h = self._ck = NAME
        self._mix_hash(prologue)

    def _enter(self, step):
        # Cleared first, so a handshake that failed or was used out of order stays dead.
        current, self._step = self._step, None
        if current != step:
            raise NoiseError("handshake step out of order")

    def _mix_hash(self, data):
        self._h = hashlib.sha256(self._h + data).digest()

    def _mix_key(self, material):
        self._ck, self._k = _hkdf(self._ck, material, 2)

    def _mix_ephemeral(self, public):
        self._mix_hash(public)
        self._mix_key(public)  # the extra step that psk patterns need (Noise 9.2)

    def _mix_psk(self):
        self._ck, temp, self._k = _hkdf(self._ck, self._psk, 3)
        self._mix_hash(temp)

    # Every handshake key in this pattern is used exactly once, so its counter is always 0.
    def _seal(self, data):
        out = AESGCM(self._k).encrypt(_nonce(0), data, self._h)
        self._mix_hash(out)
        return out

    def _open(self, data):
        try:
            out = AESGCM(self._k).decrypt(_nonce(0), data, self._h)
        except InvalidTag:
            raise NoiseError("handshake failed") from None
        self._mix_hash(data)
        return out

    def _open_empty(self, data):
        if self._open(data):
            raise NoiseError("handshake payload must be empty")

    def _split(self):
        keys = _hkdf(self._ck, b"", 2)
        self._e = self._ck = self._k = self._psk = None
        return keys


class Initiator(_Handshake):
    """Keys are raw 32-byte values. Call write(), then read()."""

    def __init__(self, s, rs, psk, prologue, e=None):
        super().__init__(s, psk, prologue, e, "write")
        self._rs = rs
        self._mix_hash(rs)

    def write(self):
        self._enter("write")
        e = self._e.public_key().public_bytes_raw()
        self._mix_ephemeral(e)
        self._mix_key(_dh(self._e, self._rs))
        s = self._seal(self._s.public_key().public_bytes_raw())
        self._mix_key(_dh(self._s, self._rs))
        out = e + s + self._seal(b"")
        self._step = "read"
        return out

    def read(self, msg):
        self._enter("read")
        re_ = msg[:32]
        self._mix_ephemeral(re_)
        self._mix_key(_dh(self._e, re_))
        self._mix_key(_dh(self._s, re_))
        self._mix_psk()
        self._open_empty(msg[32:])
        send, receive = self._split()
        return Channel(self._h, send, receive)


class Responder(_Handshake):
    """Call read(), check the returned key belongs to the expected device, then write()."""

    def __init__(self, s, psk, prologue, e=None):
        super().__init__(s, psk, prologue, e, "read")
        self._mix_hash(self._s.public_key().public_bytes_raw())

    def read(self, msg):
        self._enter("read")
        self._re = msg[:32]
        self._mix_ephemeral(self._re)
        self._mix_key(_dh(self._s, self._re))
        self._rs = self._open(msg[32:80])
        self._mix_key(_dh(self._s, self._rs))
        self._open_empty(msg[80:])
        self._step = "write"
        return self._rs

    def write(self):
        self._enter("write")
        e = self._e.public_key().public_bytes_raw()
        self._mix_ephemeral(e)
        self._mix_key(_dh(self._e, self._re))
        self._mix_key(_dh(self._e, self._rs))
        self._mix_psk()
        out = e + self._seal(b"")
        receive, send = self._split()
        return out, Channel(self._h, send, receive)


class Channel:
    def __init__(self, h, send, receive):
        self.h = h
        self._send, self._receive = AESGCM(send), AESGCM(receive)
        self._sent = self._received = 0
        self._dead = False
        self._lock = threading.Lock()  # two threads must never share a counter

    def _check(self, counter):
        if self._dead:
            raise NoiseError("channel is closed")
        if counter == RESERVED_COUNTER:
            self._dead = True
            raise NoiseError("channel is used up")

    def encrypt(self, data):
        with self._lock:
            self._check(self._sent)
            if len(data) > MAX_MESSAGE - TAG:
                raise NoiseError("message too long")
            out = self._send.encrypt(_nonce(self._sent), data, b"")
            self._sent += 1
            return out

    def decrypt(self, data):
        with self._lock:
            self._check(self._received)
            try:
                if len(data) > MAX_MESSAGE:
                    raise ValueError
                out = self._receive.decrypt(_nonce(self._received), data, b"")
            except Exception:
                self._dead = True
                raise NoiseError("cannot decrypt, channel closed") from None
            self._received += 1
            return out


def _fingerprint(pub):
    return hashlib.sha256(b"host-key-v1" + pub).digest()[:8]


def pairing_code(secret, pub):
    if len(secret) != 12 or len(pub) != 32:
        raise NoiseError("bad pairing secret or key")
    return base64.b32encode(secret + _fingerprint(pub)).decode()


def parse_code(text):
    """Return (secret, fingerprint of the owner's public key)."""
    code = re.sub(r"[\s-]", "", text).upper()
    if not re.fullmatch("[A-Z2-7]{32}", code):
        raise NoiseError("bad pairing code")
    raw = base64.b32decode(code)
    return raw[:12], raw[12:]


def slot_and_psk(secret):
    return _hmac(secret, b"pair-slot-v1")[:16].hex(), _hmac(secret, b"pair-psk-v1")


def compare_code(h):
    number = int.from_bytes(hashlib.sha256(b"compare-v1" + h).digest()[:4], "big")
    return f"{number % 1000000:06d}"
