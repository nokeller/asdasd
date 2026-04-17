#!/usr/bin/env python3
"""
login_sim.py — Meta Business Suite login simulator CLI.

Usage:
  python login_sim.py --contact EMAIL_OR_PHONE --password PASSWORD
  python login_sim.py --contact EMAIL_OR_PHONE --password PASSWORD --totp-secret BASE32SECRET
  python login_sim.py --contact EMAIL_OR_PHONE --password PASSWORD --totp-code 123456
  python login_sim.py --contact EMAIL_OR_PHONE --password PASSWORD \\
      --device-id 036d7d3c-6c2d-480e-8843-2ebe3ad08212 \\
      --family-device-id 9b8dc043-4c02-44a3-86d5-7265c000c6cf \\
      --verbose

Output: JSON to stdout.
  {
    "success": true,
    "access_token": "EAABu2IFZCq3...",
    "uid": 61572328957569,
    "session_key": "5.yYZY...",
    "secret": "0f0d2cde...",
    "machine_id": "pBXiaaoQ...",
    "needs_2fa": false,
    "two_step_context": null,
    "error": null
  }

Exit codes: 0 = success, 1 = login failed.

Encrypt-only mode (no network):
  python login_sim.py --encrypt-only --password MYPASSWORD
  Prints the #PWD_ENC:2 string and blob analysis, exits.
"""

import argparse
import json
import sys

from metabs_sim.crypto import encrypt_password, parse_pwd_enc
from metabs_sim.keys import KEY_125_ID, KEY_125_PEM


def cmd_encrypt_only(password: str, key_id: int, pem: str) -> None:
    """Print encryption output without making any network calls."""
    field = encrypt_password(password, key_id, pem)
    parsed = parse_pwd_enc(field)
    print("=== #PWD_ENC:2 output ===")
    print(field)
    print()
    print("=== Blob structure ===")
    print(f"  version    : {parsed['version']}")
    print(f"  key_id     : {parsed['key_id']}")
    print(f"  timestamp  : {parsed['timestamp']}")
    print(f"  iv         : {parsed['iv_hex']}")
    print(f"  rsa_ct_len : {parsed['rsa_ct_len']} bytes  ({parsed['rsa_ct_len']*8}-bit RSA)")
    print(f"  rsa_ct[:8] : {parsed['rsa_ct_prefix_hex']}")
    print(f"  gcm_tag    : {parsed['tag_hex']}")
    print(f"  ct_len     : {parsed['ciphertext_hex'] and len(parsed['ciphertext_hex'])//2} bytes (= password len)")
    print(f"  blob_total : {parsed['blob_len']} bytes")
    print()
    expected = 1 + 1 + 12 + 2 + parsed["rsa_ct_len"] + 16 + parsed["password_len"]
    match = "✓" if parsed["blob_len"] == expected else "✗"
    print(f"  layout check: {expected} expected, {parsed['blob_len']} actual {match}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Meta Business Suite login simulator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--contact",          help="Email or phone (no + prefix)")
    ap.add_argument("--password",         required=True, help="Plaintext password")
    ap.add_argument("--totp-secret",      help="TOTP secret (base32) for 2FA accounts")
    ap.add_argument("--totp-code",        help="Explicit 6-digit 2FA code")
    ap.add_argument("--device-id",        help="Stable device UUID (auto if omitted)")
    ap.add_argument("--family-device-id", help="Stable family device UUID (auto if omitted)")
    ap.add_argument("--verbose",          action="store_true")
    ap.add_argument(
        "--encrypt-only",
        action="store_true",
        help="Only produce and print the #PWD_ENC:2 string, no network calls",
    )
    args = ap.parse_args()

    if args.encrypt_only:
        cmd_encrypt_only(args.password, KEY_125_ID, KEY_125_PEM)
        sys.exit(0)

    if not args.contact:
        ap.error("--contact is required unless --encrypt-only is set")

    from metabs_sim.login import login

    result = login(
        contact_point=args.contact,
        password=args.password,
        device_id=args.device_id,
        family_device_id=args.family_device_id,
        totp_secret=args.totp_secret,
        totp_code=args.totp_code,
        verbose=args.verbose,
    )

    out = {
        "success":          result.success,
        "access_token":     result.access_token,
        "uid":              result.uid,
        "session_key":      result.session_key,
        "secret":           result.secret,
        "machine_id":       result.machine_id,
        "needs_2fa":        result.needs_2fa,
        "two_step_context": result.two_step_context,
        "error":            result.error,
    }
    print(json.dumps(out, indent=2))
    sys.exit(0 if result.success else 1)


if __name__ == "__main__":
    main()
