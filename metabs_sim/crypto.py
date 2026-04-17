"""
metabs_sim/crypto.py
--------------------
Implements #PWD_ENC:2 — Meta's password encryption scheme used in all login
flows for Meta Business Suite (and other Meta apps).

Algorithm confirmed from:
  1. Frida hook on com.facebook.cryptopub.CryptoPubNative.encrypt():
       arg[0] = key_id (int)
       arg[1] = RSA public key PEM (str)
       arg[2] = plaintext password (str)
       arg[3] = unix timestamp as decimal string — this is the AES-GCM AAD
  2. projectaria_tools open-source reference (Apache-2.0) at
     projectaria_tools/aria_mps_cli/cli_lib/authentication.py
  3. Byte-layout verification against 3 independent captured blobs.

Wire format: #PWD_ENC:2:<unix_seconds>:<standard_base64(blob)>

Blob binary layout:
  offset  size  field
  ------  ----  -----
    0       1   format_version      = 0x01
    1       1   key_id              (byte, from pwd_key_fetch or hardcoded)
    2      12   iv                  (random AES-GCM 96-bit nonce)
   14       2   aes_key_ct_len_LE   (uint16 little-endian = RSA modulus bytes; 256 for 2048-bit)
   16      N    aes_key_ct          (RSA-PKCS1v15 ciphertext of the random 32-byte AES key)
  16+N    16    aes_gcm_tag         (GCM authentication tag — comes BEFORE ciphertext in blob)
  32+N    rest  aes_gcm_ciphertext  (AES-256-GCM of plaintext password, AAD = timestamp string)

Length check: 1+1+12+2+N+16+len(password) == len(blob)
  - 2048-bit key (N=256): blob = 288 + len(password) bytes
  - Verified: flow19 pw=9  → blob=297 ✓, flow41 pw=20 → blob=308 ✓, capture-example pw=18 → blob=306 ✓

NOTE: Uses PKCS1_v1_5 (NOT OAEP) for RSA. AAD is timestamp string, NOT empty.
NOTE: Output uses STANDARD base64 (has +, /, = padding) — NOT urlsafe.
"""

import os
import time
import base64
import struct
from typing import Optional

from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Random import get_random_bytes


def encrypt_password(
    password: str,
    key_id: int,
    pub_key_pem: str,
    timestamp: Optional[int] = None,
) -> str:
    """
    Encrypt a plaintext password into the #PWD_ENC:2 format.

    Parameters
    ----------
    password    : plaintext password string
    key_id      : integer key identifier (e.g. 125); goes into blob byte [1]
    pub_key_pem : RSA public key in PEM format (PKCS#8 SubjectPublicKeyInfo)
    timestamp   : unix seconds to embed (defaults to int(time.time()))

    Returns
    -------
    str  — e.g. "#PWD_ENC:2:1776424331:AX0Gy..."
    """
    if timestamp is None:
        timestamp = int(time.time())
    ts_str = str(timestamp)

    # Random AES-256 key and GCM nonce
    aes_key = get_random_bytes(32)
    iv = get_random_bytes(12)

    # AES-256-GCM encryption; AAD = timestamp as UTF-8 bytes
    cipher_gcm = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
    cipher_gcm.update(ts_str.encode("utf-8"))
    ciphertext, tag = cipher_gcm.encrypt_and_digest(password.encode("utf-8"))

    # RSA-PKCS1v15 wrap of the AES key (NOT OAEP)
    pub_key = RSA.import_key(pub_key_pem)
    rsa_ct = PKCS1_v1_5.new(pub_key).encrypt(aes_key)

    # Assemble blob
    blob = (
        bytes([1, key_id & 0xFF])          # version=1, key_id
        + iv                                # 12-byte GCM nonce
        + struct.pack("<H", len(rsa_ct))    # rsa_ct length, little-endian uint16
        + rsa_ct                            # RSA-wrapped AES key
        + tag                               # 16-byte GCM tag
        + ciphertext                        # encrypted password
    )

    # Standard base64 (NOT urlsafe) — confirmed from all captured blobs
    b64 = base64.b64encode(blob).decode("ascii")
    return f"#PWD_ENC:2:{ts_str}:{b64}"


def parse_pwd_enc(field: str) -> dict:
    """
    Decode a #PWD_ENC:2 blob back to its structural components.
    Useful for verification and debugging. Cannot decrypt without the RSA private key.

    Returns dict with: version, key_id, iv_hex, rsa_ct_len, rsa_ct_hex,
                       tag_hex, ciphertext_hex, timestamp, password_len
    """
    parts = field.split(":")
    assert parts[0] == "#PWD_ENC" and parts[1] == "2", "Not a #PWD_ENC:2 field"
    timestamp = int(parts[2])
    blob = base64.b64decode(parts[3] + "==")  # extra padding is harmless

    version = blob[0]
    key_id = blob[1]
    iv = blob[2:14]
    rsa_ct_len = struct.unpack_from("<H", blob, 14)[0]
    rsa_ct = blob[16:16 + rsa_ct_len]
    tag = blob[16 + rsa_ct_len:16 + rsa_ct_len + 16]
    ct = blob[16 + rsa_ct_len + 16:]

    return {
        "version": version,
        "key_id": key_id,
        "timestamp": timestamp,
        "iv_hex": iv.hex(),
        "rsa_ct_len": rsa_ct_len,
        "rsa_ct_prefix_hex": rsa_ct[:8].hex(),
        "tag_hex": tag.hex(),
        "ciphertext_hex": ct.hex(),
        "password_len": len(ct),
        "blob_len": len(blob),
    }
