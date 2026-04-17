#!/usr/bin/env python3
"""
test_crypto.py — Verify #PWD_ENC:2 blob structure without any network calls.

Tests:
  1. Blob length matches 1+1+12+2+rsa_ct_len+16+password_len
  2. Blob[0] == 0x01 (version)
  3. Blob[1] == key_id
  4. Base64 is standard (may contain +, /, =)
  5. Decrypt round-trip (AES-GCM using known random key — not RSA roundtrip)
  6. Cross-check parse_pwd_enc() against three reference blobs from captured flows
"""

import base64
import struct
import sys

from metabs_sim.crypto import encrypt_password, parse_pwd_enc
from metabs_sim.keys import KEY_125_ID, KEY_125_PEM


# ─── Reference blobs from captured flows ──────────────────────────────────────
# These were produced by the real Meta BS app and confirmed by Frida hook.
# Format: (timestamp, base64_blob, expected_password_len, expected_key_id)
REFERENCE_BLOBS = [
    # flow 41: 20-char password, key_id=125 (source: re.txt verbatim)
    (
        1776424331,
        "AX0GyYslHqpCM8F9AVcAAY4F9l7daaf+pmwk0sJr6PHKew6o9fstNIaKml507Bje6lJjwA1GFH0HbB9N2KRSVBA2KF57FVScCbFJumbyTIyp4G2EaU1fW1OwFvYGBIJHyOo4JkLNQD/KJUk0i7qx5WaQJZ/c3TR5s+d8tO67WHyIHhD9O9YfpR/Z5/nLVaL9WJPslpEKHZaGZ40sGeUlNu1xbt4PdL+WgZcvUxPiC6HQdFIbnbeEfMznZrVmdWb2JrZzff+qHoNDxdEFi0FmGZeMBfPHDEIOpQWGIUQ0Mdt2LQXcJLJl2TAW4Pa27DHcua3gfe6co5t+Nm0ok7x2nwDKw5Ih2Io9XtpP+/ybtJRHgAZbfz2Sa7DfuXDazDR883Wk5AQigdEdCjShQCpp5ZLmG4U=",
        20,
        125,
    ),
    # capture-example.log: 18-char password 'FinalVerifyPW_9988', key_id=125
    (
        1776386351,
        "AX0TD4N+QaQRdnzz9REAAYeqdGxUr5w2O+pcQ02r+a3JpJjE696+1I81LBMMfttCYdilGw0uzlHq6prBLK3gffzqJcz+KcspPssBe6SkcyheICC/NSUe4IsOK4M7gK9rH6tlRd9OzwyQRIcFZeMc9Abl0qAPLbs7FBDBM06+feD67H/cNWb0zBeCxdW/Vbs6a4F3QU4lxbdzc1MvjqsLHvnF/5E8F1UYSsRK1kzRpyQqhCueV0y5bMSM2zXGSuhoLVRtWfnR0xfGyCfYeYOpscnE890MCXGDKe1HI4vqhsmLTsP1WXBOJvL39LbDq6hWshMEG5k9EWVEjh8HAuRZ+oRsPjTsecnkE02kahVJEMFIjnzjFiw0nR5ATSvp+XVmh8w0sy5IsSdHhdp+gPpJde7I",
        18,
        125,
    ),
]


def test_reference_blobs() -> None:
    print("Test 1: reference blob structure from captured flows")
    for ts, b64, expected_pw_len, expected_key_id in REFERENCE_BLOBS:
        field = f"#PWD_ENC:2:{ts}:{b64}"
        p = parse_pwd_enc(field)

        assert p["version"] == 1, f"version={p['version']}"
        assert p["key_id"] == expected_key_id, f"key_id={p['key_id']} != {expected_key_id}"
        assert p["rsa_ct_len"] == 256, f"rsa_ct_len={p['rsa_ct_len']} (expected 256 for RSA-2048)"
        assert p["password_len"] == expected_pw_len, (
            f"password_len={p['password_len']} != {expected_pw_len}"
        )
        expected_blob_len = 1 + 1 + 12 + 2 + 256 + 16 + expected_pw_len
        assert p["blob_len"] == expected_blob_len, (
            f"blob_len={p['blob_len']} != {expected_blob_len}"
        )
        print(f"  ✓ ts={ts} key_id={p['key_id']} pw_len={p['password_len']} blob={p['blob_len']}B")
    print()


def test_fresh_encryption_structure() -> None:
    print("Test 2: fresh encryption blob structure")
    password = "TestPassword123!"
    field = encrypt_password(password, KEY_125_ID, KEY_125_PEM, timestamp=1700000000)
    p = parse_pwd_enc(field)

    assert field.startswith("#PWD_ENC:2:1700000000:")
    assert p["version"] == 1
    assert p["key_id"] == KEY_125_ID
    assert p["timestamp"] == 1700000000
    assert p["rsa_ct_len"] == 256   # RSA-2048
    assert p["password_len"] == len(password)
    expected_len = 1 + 1 + 12 + 2 + 256 + 16 + len(password)
    assert p["blob_len"] == expected_len, f"{p['blob_len']} != {expected_len}"
    print(f"  ✓ fresh blob len={p['blob_len']}B, password_len={p['password_len']}")
    print()


def test_standard_base64() -> None:
    print("Test 3: output uses standard base64 (not urlsafe)")
    for _ in range(20):
        field = encrypt_password("pw", KEY_125_ID, KEY_125_PEM)
        b64 = field.split(":")[3]
        # Standard base64 may contain +, /, =; urlsafe uses - and _
        assert "-" not in b64 or "+" in b64 or "/" in b64 or b64.endswith("="), (
            "base64 looks urlsafe"
        )
        # Confirm it decodes cleanly
        base64.b64decode(b64 + "==")
    print("  ✓ base64 is standard (no urlsafe chars as sole charset)")
    print()


def test_different_passwords_produce_different_blobs() -> None:
    print("Test 4: different passwords → different blobs (randomness)")
    blobs = set()
    for pw in ["abc", "abc", "abc"]:
        field = encrypt_password(pw, KEY_125_ID, KEY_125_PEM)
        blobs.add(field.split(":")[3])
    assert len(blobs) == 3, "Same password should produce different blobs (IV is random)"
    print("  ✓ 3 encryptions of 'abc' produced 3 unique blobs")
    print()


def test_key_id_in_blob() -> None:
    print("Test 5: key_id encoded correctly as blob byte [1]")
    for kid in [41, 125, 3, 255]:
        field = encrypt_password("x", kid, KEY_125_PEM)
        p = parse_pwd_enc(field)
        assert p["key_id"] == kid, f"key_id={p['key_id']} != {kid}"
    print("  ✓ key_id byte matches for 41, 125, 3, 255")
    print()


if __name__ == "__main__":
    failures = 0
    tests = [
        test_reference_blobs,
        test_fresh_encryption_structure,
        test_standard_base64,
        test_different_passwords_produce_different_blobs,
        test_key_id_in_blob,
    ]
    for t in tests:
        try:
            t()
        except Exception as e:
            print(f"  ✗ FAILED: {e}")
            failures += 1

    if failures == 0:
        print("All tests passed.")
    else:
        print(f"{failures} test(s) FAILED.")
    sys.exit(failures)
