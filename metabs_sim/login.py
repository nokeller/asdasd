"""
metabs_sim/login.py
-------------------
High-level login() entrypoint — orchestrates the 3-stage flow.
"""

from dataclasses import dataclass, field
from typing import Optional

import requests

from .ids import Session
from .crypto import encrypt_password
from .keys import KEY_125_ID, KEY_125_PEM
from .wire import stage1_process_client_data, stage3_send_login, stage4_verify_2fa


@dataclass
class LoginResult:
    success:          bool
    access_token:     Optional[str] = None
    uid:              Optional[int] = None
    session_key:      Optional[str] = None
    secret:           Optional[str] = None
    machine_id:       Optional[str] = None
    needs_2fa:        bool = False
    two_step_context: Optional[str] = None
    error:            Optional[str] = None

    def __repr__(self) -> str:
        if self.success:
            return f"LoginResult(success=True, uid={self.uid}, access_token={str(self.access_token)[:20]}…)"
        return f"LoginResult(success=False, needs_2fa={self.needs_2fa}, error={self.error!r})"


def login(
    contact_point: str,
    password: str,
    device_id:        Optional[str] = None,
    family_device_id: Optional[str] = None,
    totp_secret:      Optional[str] = None,
    totp_code:        Optional[str] = None,
    key_id:           int = KEY_125_ID,
    pub_key_pem:      str = KEY_125_PEM,
    verbose:          bool = False,
) -> LoginResult:
    """
    Full Meta Business Suite login flow (Stages 1 + 3, plus Stage 4 if 2FA).

    Parameters
    ----------
    contact_point    : email address OR phone number without '+' (e.g. '61572328957569')
    password         : plaintext password
    device_id        : stable per-install UUID (auto-generated if None)
    family_device_id : stable per-install UUID (auto-generated if None)
    totp_secret      : TOTP shared secret (base32), e.g. from a 2FA authenticator export.
                       Requires `pyotp` to be installed.
    totp_code        : explicit 6-digit 2FA code (alternative to totp_secret)
    key_id           : RSA key identifier to embed in blob (default 125)
    pub_key_pem      : RSA public key matching key_id (default KEY_125_PEM)
    verbose          : print request/response info

    Returns
    -------
    LoginResult — check .success; on success .access_token / .uid are set.
                  If 2FA is required and no TOTP supplied, .needs_2fa=True
                  and .two_step_context contains the token for a manual Stage 4 call.
    """
    sess = Session(device_id=device_id, family_device_id=family_device_id)
    sess.new_attempt()

    if verbose:
        print(f"[login] device_id={sess.device_id}")
        print(f"[login] family_device_id={sess.family_device_id}")
        print(f"[login] waterfall_id={sess.waterfall_id}")

    http = requests.Session()

    # Stage 1: get AAC
    if verbose:
        print("[login] Stage 1 — process_client_data_and_redirect")
    aac = stage1_process_client_data(sess, http, verbose=verbose)

    # Encrypt password
    pwd_enc = encrypt_password(password, key_id, pub_key_pem)
    if verbose:
        print(f"[login] encrypted password: {pwd_enc[:60]}…")

    # Stage 3: send credentials
    if verbose:
        print("[login] Stage 3 — send_login_request")
    result = stage3_send_login(sess, http, contact_point, pwd_enc, aac, verbose=verbose)

    if verbose:
        print(f"[login] stage3 result: {result['result']}")

    if result["result"] == "success":
        s = result["session"]
        uid_raw = s.get("uid")
        try:
            uid = int(uid_raw)
        except (TypeError, ValueError):
            uid = uid_raw
        return LoginResult(
            success=True,
            access_token=s.get("access_token"),
            uid=uid,
            session_key=s.get("session_key"),
            secret=s.get("secret"),
            machine_id=s.get("machine_id"),
        )

    if result["result"] == "2fa_required":
        ctx = result["two_step_context"]

        # Resolve 2FA code
        code = totp_code
        if not code and totp_secret:
            try:
                import pyotp
                code = pyotp.TOTP(totp_secret).now()
                if verbose:
                    print(f"[login] TOTP code: {code}")
            except ImportError:
                return LoginResult(
                    success=False,
                    needs_2fa=True,
                    two_step_context=ctx,
                    error="2FA required but pyotp not installed (pip install pyotp)",
                )

        if not code:
            return LoginResult(
                success=False,
                needs_2fa=True,
                two_step_context=ctx,
                error="2FA required — provide --totp-secret or --totp-code",
            )

        # Stage 4: verify 2FA code
        if verbose:
            print(f"[login] Stage 4 — verify_code.async (code={code})")
        r2 = stage4_verify_2fa(sess, http, ctx, code, verbose=verbose)

        if verbose:
            print(f"[login] stage4 result: {r2['result']}")

        if r2["result"] == "success":
            s = r2["session"]
            uid_raw = s.get("uid")
            try:
                uid = int(uid_raw)
            except (TypeError, ValueError):
                uid = uid_raw
            return LoginResult(
                success=True,
                access_token=s.get("access_token"),
                uid=uid,
                session_key=s.get("session_key"),
                secret=s.get("secret"),
                machine_id=s.get("machine_id"),
            )
        return LoginResult(success=False, error=f"2FA verify failed: {r2}")

    if result["result"] == "bad_credentials":
        return LoginResult(success=False, error="Bad credentials")

    if result["result"] == "checkpoint":
        return LoginResult(success=False, error="Account checkpoint — manual action required")

    if result["result"] == "rate_limited":
        return LoginResult(success=False, error="Rate limited by server")

    return LoginResult(success=False, error=f"Unexpected result: {result}")
