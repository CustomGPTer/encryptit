# SPDX-License-Identifier: GPL-3.0-only
# EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
# Forks must keep the torusapps.com credit. See NOTICE.
"""Independent public age v1 interoperability tests using Python cryptography."""
import base64
import hashlib
import hmac
import os
import pathlib
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

CHUNK = 65536
VERSION = b"age-encryption.org/v1"
PASSWORD = b"Synthetic only - interoperability 2026"


def b64(x):
    return base64.b64encode(x).rstrip(b"=")


def unb64(x):
    return base64.b64decode(x + b"=" * ((-len(x)) % 4), validate=True)


def hkdf(key, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(key)


def wrap_key(password, salt, work):
    return Scrypt(salt=VERSION + b"/scrypt" + salt, length=32, n=2**work, r=8, p=1).derive(password)


def reference_encode(plain, password, work=12):
    file_key, salt, payload_nonce = os.urandom(16), os.urandom(16), os.urandom(16)
    body = ChaCha20Poly1305(wrap_key(password, salt, work)).encrypt(bytes(12), file_key, None)
    head = VERSION + b"\n-> scrypt " + b64(salt) + b" " + str(work).encode() + b"\n" + b64(body) + b"\n---"
    digest = hmac.new(hkdf(file_key, None, b"header"), head, hashlib.sha256).digest()
    key = ChaCha20Poly1305(hkdf(file_key, payload_nonce, b"payload"))
    blocks = [plain[i:i+CHUNK] for i in range(0, len(plain), CHUNK)] or [b""]
    payload = b"".join(key.encrypt(i.to_bytes(11,"big") + bytes([int(i == len(blocks)-1)]), block, None) for i,block in enumerate(blocks))
    return head + b" " + b64(digest) + b"\n" + payload_nonce + payload


def reference_decode(ciphertext, password):
    version, stanza, body, macline, payload = ciphertext.split(b"\n", 4)
    assert version == VERSION
    prefix, recipient, salt, work = stanza.split(b" ")
    assert (prefix, recipient) == (b"->", b"scrypt")
    file_key = ChaCha20Poly1305(wrap_key(password, unb64(salt), int(work))).decrypt(bytes(12), unb64(body), None)
    prefix, digest = macline.split(b" ")
    assert prefix == b"---"
    header = b"\n".join([version,stanza,body,prefix])
    assert hmac.compare_digest(unb64(digest), hmac.new(hkdf(file_key,None,b"header"),header,hashlib.sha256).digest())
    nonce, payload = payload[:16], payload[16:]
    key = ChaCha20Poly1305(hkdf(file_key,nonce,b"payload"))
    blocks = [payload[i:i+CHUNK+16] for i in range(0,len(payload),CHUNK+16)]
    assert blocks and len(blocks[-1]) >= 16
    return b"".join(key.decrypt(i.to_bytes(11,"big") + bytes([int(i==len(blocks)-1)]), block,None) for i,block in enumerate(blocks))


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python check_age.py JAVA_CLASSPATH")
    classpath = sys.argv[1]
    java = os.environ.get("JAVA_BINARY", "java")
    env = dict(os.environ, ENCRYPTIT_TEST_PASSWORD=PASSWORD.decode())
    with tempfile.TemporaryDirectory(prefix="encryptit-format-test-") as directory:
        folder = pathlib.Path(directory)
        plain, encoded, recovered = folder/"fixture", folder/"fixture.age", folder/"recovered"
        def run(action, source, destination, factor=None, success=True, custom_env=env):
            result = subprocess.run([java,"-cp",classpath,"uk.jj.encryptit.AgeHarnessKt",action,str(source),str(destination)] + ([] if factor is None else [str(factor)]),env=custom_env,capture_output=True)
            assert (result.returncode == 0) == success, result.stderr.decode(errors="replace")
        for length in [0,1,63,65535,65536,65537,131072,131073]:
            payload = os.urandom(length)
            plain.write_bytes(payload)
            run("encrypt",plain,encoded,12)
            assert reference_decode(encoded.read_bytes(),PASSWORD)==payload
            encoded.write_bytes(reference_encode(payload,PASSWORD))
            run("decrypt",encoded,recovered)
            assert recovered.read_bytes()==payload
            print(f"Bidirectional independent format check: {length} bytes — PASS")
        plain.write_bytes(os.urandom(150000))
        run("encrypt",plain,encoded,17)
        good = encoded.read_bytes()
        assert reference_decode(good,PASSWORD)==plain.read_bytes()
        run("decrypt",encoded,recovered)
        assert recovered.read_bytes()==plain.read_bytes()
        print("Default memory-hard work factor 17 — PASS")
        unicode_password = "Synthetic café — 東京 — 🔐 2026"
        unicode_env = dict(env, ENCRYPTIT_TEST_PASSWORD=unicode_password)
        payload = "Unicode test: naïve, café, 東京".encode("utf-8")
        plain.write_bytes(payload)
        run("encrypt",plain,encoded,12,custom_env=unicode_env)
        assert reference_decode(encoded.read_bytes(),unicode_password.encode("utf-8")) == payload
        encoded.write_bytes(reference_encode(payload,unicode_password.encode("utf-8")))
        run("decrypt",encoded,recovered,custom_env=unicode_env)
        assert recovered.read_bytes() == payload
        print("Unicode password round trip — PASS")
        plain.write_bytes(os.urandom(150000))
        run("encrypt",plain,encoded,17)
        good = encoded.read_bytes()
        run("decrypt",encoded,recovered,success=False,custom_env=dict(env,ENCRYPTIT_TEST_PASSWORD="Incorrect password"))
        print("Wrong password rejected — PASS")
        encoded.write_bytes(good[:-1])
        run("decrypt",encoded,recovered,success=False)
        print("Truncated ciphertext rejected — PASS")
        modified=bytearray(good);modified[-18]^=1;encoded.write_bytes(modified)
        run("decrypt",encoded,recovered,success=False)
        print("Tampered ciphertext rejected — PASS")


if __name__ == "__main__":
    main()
