import json
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import noise
from noise import Initiator, NoiseError, Responder

VECTORS = json.loads((Path(__file__).parent.parent / "docs" / "cloud-vectors.json").read_text())
V, APP = VECTORS["noise"], VECTORS["app"]
hx = bytes.fromhex
PSK, PROLOGUE = hx(V["init_psks"][0]), hx(V["init_prologue"])
I_KEY, R_KEY, R_PUB = hx(V["init_static"]), hx(V["resp_static"]), hx(V["init_remote_static"])
# u = 0, u = 1, and p - 1: public keys whose shared secret is always zero.
LOW_ORDER = [bytes(32), b"\1" + bytes(31), b"\xec" + b"\xff" * 30 + b"\x7f"]


def public(private):
    return noise._private(private).public_key().public_bytes_raw()


def handshake(initiator=None, responder=None):
    i = initiator or Initiator(I_KEY, R_PUB, PSK, PROLOGUE)
    r = responder or Responder(R_KEY, PSK, PROLOGUE)
    r.read(i.write())
    message, theirs = r.write()
    return i.read(message), theirs


class VectorAESGCM:
    """The published vector has handshake payloads, but this protocol only allows empty ones.
    Swap them in at the cipher, so the shipped code needs no payload option."""
    payloads, opened = [], []

    def __init__(self, key):
        self.real = AESGCM(key)

    def encrypt(self, nonce, data, ad):
        return self.real.encrypt(nonce, data or self.payloads.pop(0), ad)

    def decrypt(self, nonce, data, ad):
        out = self.real.decrypt(nonce, data, ad)
        if ad and len(data) != 48:  # a handshake payload, not the sealed static key
            self.opened.append(out)
            return b""
        return out


AESGCM = noise.AESGCM


class NoiseTest(unittest.TestCase):
    def test_published_vector_both_roles(self):
        self.assertEqual(V["protocol_name"].encode(), noise.NAME)
        messages = [(hx(m["payload"]), hx(m["ciphertext"])) for m in V["messages"]]
        VectorAESGCM.payloads, VectorAESGCM.opened = [m[0] for m in messages[:2]], []
        with mock.patch.object(noise, "AESGCM", VectorAESGCM):
            i = Initiator(I_KEY, R_PUB, PSK, PROLOGUE, hx(V["init_ephemeral"]))
            r = Responder(R_KEY, hx(V["resp_psks"][0]), hx(V["resp_prologue"]), hx(V["resp_ephemeral"]))
            first = i.write()
            self.assertEqual(first, messages[0][1])
            self.assertEqual(first[:32], public(hx(V["init_ephemeral"])))
            self.assertEqual(r.read(messages[0][1]), public(I_KEY))
            second, theirs = r.write()
            self.assertEqual(second, messages[1][1])
            self.assertEqual(second[:32], public(hx(V["resp_ephemeral"])))
            mine = i.read(messages[1][1])
        self.assertEqual(VectorAESGCM.opened, [m[0] for m in messages[:2]])
        self.assertEqual(mine.h, hx(V["handshake_hash"]))
        self.assertEqual(theirs.h, hx(V["handshake_hash"]))
        self.assertEqual(len(messages), 6)
        for n, (payload, ciphertext) in enumerate(messages[2:]):
            sender, receiver = (theirs, mine) if n % 2 else (mine, theirs)
            self.assertEqual(sender.encrypt(payload), ciphertext)
            self.assertEqual(receiver.decrypt(ciphertext), payload)

    def test_app_vectors(self):
        secret, pub = hx(APP["secret"]), hx(APP["owner_public"])
        self.assertEqual(noise.pairing_code(secret, pub), APP["code"])
        typed = "-".join(APP["code"][n:n + 4] for n in range(0, 32, 4)).lower() + " \n"
        self.assertEqual(noise.parse_code(typed), (secret, hx(APP["fp"])))
        self.assertEqual(noise.slot_and_psk(secret), (APP["slot"], hx(APP["psk"])))
        self.assertEqual(noise.compare_code(hx(APP["h"])), APP["compare"])
        # Always six digits, so leading zeros stay.
        self.assertTrue(all(len(noise.compare_code(bytes([n]))) == 6 for n in range(200)))
        self.assertTrue(any(noise.compare_code(bytes([n]))[0] == "0" for n in range(200)))
        for bad in ["", APP["code"][:-1], APP["code"] + "A", "1" + APP["code"][1:], "é" + APP["code"][1:]]:
            with self.assertRaises(NoiseError):
                noise.parse_code(bad)

    def test_any_flipped_byte_is_rejected(self):
        first = Initiator(I_KEY, R_PUB, PSK, PROLOGUE).write()
        self.assertEqual(len(first), 96)
        for n in range(len(first)):
            r = Responder(R_KEY, PSK, PROLOGUE)
            with self.assertRaises(NoiseError):
                r.read(flip(first, n))
            with self.assertRaises(NoiseError):  # a failed handshake cannot go on
                r.write()
        for n in range(48):
            i, r = Initiator(I_KEY, R_PUB, PSK, PROLOGUE), Responder(R_KEY, PSK, PROLOGUE)
            r.read(i.write())
            second = r.write()[0]
            self.assertEqual(len(second), 48)
            with self.assertRaises(NoiseError):
                i.read(flip(second, n))
            with self.assertRaises(NoiseError):  # not even with the right message
                i.read(second)
        for n in range(5 + 16):
            mine, theirs = handshake()
            sealed = mine.encrypt(b"hello")
            with self.assertRaises(NoiseError):
                theirs.decrypt(flip(sealed, n))
            self.assert_dead(theirs, sealed)

    def test_cut_or_extended_message_is_rejected(self):
        first = Initiator(I_KEY, R_PUB, PSK, PROLOGUE).write()
        for bad in [first[:n] for n in range(96)] + [first + b"\0"]:
            with self.assertRaises(NoiseError):
                Responder(R_KEY, PSK, PROLOGUE).read(bad)
        for n in range(49):
            i, r = Initiator(I_KEY, R_PUB, PSK, PROLOGUE), Responder(R_KEY, PSK, PROLOGUE)
            r.read(i.write())
            second = r.write()[0]
            with self.assertRaises(NoiseError):
                i.read(second[:n] if n < 48 else second + b"\0")
        for n in range(21):
            mine, theirs = handshake()
            sealed = mine.encrypt(b"hello")
            with self.assertRaises(NoiseError):
                theirs.decrypt(sealed[:n])
            self.assert_dead(theirs, sealed)

    def test_handshake_payload_must_be_empty(self):
        VectorAESGCM.payloads = [b"x", b"x"]
        i, r = Initiator(I_KEY, R_PUB, PSK, PROLOGUE), Responder(R_KEY, PSK, PROLOGUE)
        with mock.patch.object(noise, "AESGCM", VectorAESGCM):
            first = i.write()
        with self.assertRaisesRegex(NoiseError, "payload"):
            r.read(first)
        i, r = Initiator(I_KEY, R_PUB, PSK, PROLOGUE), Responder(R_KEY, PSK, PROLOGUE)
        r.read(i.write())
        with mock.patch.object(noise, "AESGCM", VectorAESGCM):
            second = r.write()[0]
        with self.assertRaisesRegex(NoiseError, "payload"):
            i.read(second)

    def test_wrong_psk_prologue_or_responder_key_fails(self):
        # The psk joins in message 2, so the initiator is the first to notice a wrong one.
        i, r = Initiator(I_KEY, R_PUB, PSK, PROLOGUE), Responder(R_KEY, bytes(32), PROLOGUE)
        self.assertEqual(r.read(i.write()), public(I_KEY))
        with self.assertRaises(NoiseError):
            i.read(r.write()[0])
        with self.assertRaises(NoiseError):
            handshake(responder=Responder(R_KEY, PSK, PROLOGUE + b"x"))
        with self.assertRaises(NoiseError):
            handshake(responder=Responder(I_KEY, PSK, PROLOGUE))
        for size in (0, 31, 33):
            with self.assertRaises(NoiseError):
                Responder(R_KEY, bytes(size), PROLOGUE)

    def test_replayed_or_skipped_frame_fails(self):
        mine, theirs = handshake()
        first = mine.encrypt(b"one")
        self.assertEqual(theirs.decrypt(first), b"one")
        with self.assertRaises(NoiseError):
            theirs.decrypt(first)
        self.assert_dead(theirs, mine.encrypt(b"two"))

        mine, theirs = handshake()
        first, second = mine.encrypt(b"one"), mine.encrypt(b"two")
        with self.assertRaises(NoiseError):
            theirs.decrypt(second)
        self.assert_dead(theirs, first)

        mine, theirs = handshake()  # a frame sent back to its own sender
        with self.assertRaises(NoiseError):
            mine.decrypt(mine.encrypt(b"one"))

    def test_all_zero_public_key_is_rejected(self):
        for bad in LOW_ORDER:
            with self.assertRaises(NoiseError):
                Responder(R_KEY, PSK, PROLOGUE).read(bad + bytes(64))
            with self.assertRaises(NoiseError):
                Initiator(I_KEY, bad, PSK, PROLOGUE).write()
            i = Initiator(I_KEY, R_PUB, PSK, PROLOGUE)
            i.write()
            with self.assertRaisesRegex(NoiseError, "bad public key"):
                i.read(bad + bytes(16))

    def test_handshake_steps_run_once_and_in_order(self):
        i = Initiator(I_KEY, R_PUB, PSK, PROLOGUE)
        i.write()
        with self.assertRaises(NoiseError):
            i.write()
        with self.assertRaises(NoiseError):
            Responder(R_KEY, PSK, PROLOGUE).write()

    def test_counter_limit_and_size_limit(self):
        mine, theirs = handshake()
        mine._sent = theirs._received = 2**64 - 2
        self.assertEqual(theirs.decrypt(mine.encrypt(b"last")), b"last")
        for call in (mine.encrypt, theirs.decrypt):
            with self.assertRaisesRegex(NoiseError, "used up"):
                call(b"")
        self.assert_dead(mine, b"")

        mine, theirs = handshake()
        with self.assertRaisesRegex(NoiseError, "too long"):
            mine.encrypt(bytes(65520))
        self.assertEqual(theirs.decrypt(mine.encrypt(bytes(65519))), bytes(65519))
        with self.assertRaises(NoiseError):
            theirs.decrypt(bytes(65536))
        self.assert_dead(theirs, b"")

    def test_threads_never_share_a_counter(self):
        mine, theirs = handshake()
        counters = []
        real = mine._send

        class Slow:
            def encrypt(self, nonce, data, ad):
                counters.append(int.from_bytes(nonce, "big"))
                time.sleep(0.001)
                return real.encrypt(nonce, data, ad)
        mine._send = Slow()
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(mine.encrypt, [b"x"] * 40))
        self.assertEqual(counters, list(range(40)))

    def assert_dead(self, channel, good_frame):
        with self.assertRaisesRegex(NoiseError, "closed"):
            channel.decrypt(good_frame)
        with self.assertRaisesRegex(NoiseError, "closed"):
            channel.encrypt(b"x")


def flip(data, n):
    return data[:n] + bytes([data[n] ^ 1]) + data[n + 1:]


if __name__ == "__main__":
    unittest.main()
