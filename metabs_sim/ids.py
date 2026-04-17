"""
metabs_sim/ids.py
-----------------
Client-side ID and context generation matching Meta Business Suite behaviour.

All algorithms are confirmed from:
  - Smali disassembly of metabs-patched.apk (classes dex set, 16 files)
  - Captured flow headers across 224 flows in flows.mitm
"""

import os
import uuid
import base64
import random
import string
import json
import time
from typing import Optional


# ─── Per-request IDs ──────────────────────────────────────────────────────────

def new_uuid() -> str:
    """UUIDv4 — used for device_id, family_device_id, waterfall_id,
    client_trace_id, qpl_join_id."""
    return str(uuid.uuid4())


def new_conn_uuid() -> str:
    """x-fb-conn-uuid-client: standard base64 of 16 random bytes, new per TCP session.
    Captured values: 'DAXYs/yenuMtqagcGfhVrA==' (session 1),
                     'EoxWxF5Mdk6cvlJUA9rpeg==' (session 2)."""
    return base64.b64encode(os.urandom(16)).decode("ascii")


def new_qpl_instance_id() -> int:
    """INTERNAL__latency_qpl_instance_id — large int.
    Pattern from captures: 175493073000250, 176400277800250, 176462312400169.
    The QPL id is conceptually instance<<8 | scheme_id; we use scheme_id=0."""
    return random.randrange(10**14, 10**15) * 250


def new_input_id_prefix() -> str:
    """Prefix for username_text_input_id / password_text_input_id.
    Format: '<base36(rand)>:84' / '<base36(rand)>:85'
    Captured: 't68p96', 't0u97u', 't68p96' — 6-char base36."""
    chars = string.digits + string.ascii_lowercase
    return "".join(random.choice(chars) for _ in range(6))


# ─── AAC (Account Access Context) ────────────────────────────────────────────

def gen_aac_local() -> str:
    """
    Generate an AAC blob locally (fallback if server does not echo one).

    AAC structure (confirmed from all 3 login flows):
      {"aac_init_timestamp": <unix_ts>,
       "aacjid":             "<uuidv4>",
       "aaccs":              "<base64url_no_padding_of_32_random_bytes>"}

    Note: aaccs uses BASE64URL without padding (uses '-' and '_'),
          unlike the #PWD_ENC:2 blob which uses standard base64.

    Captured examples:
      aaccs = "8F4VeT2cXy0LbI6wEFhK8RzBU114r2ZpH_RMRViDRa8"  (flow 19)
      aaccs = "4HOHp0YziCE21eoLH4MsxgLgFh7ypgBmDl6VtRXNzsE"  (flow 41)
    """
    return json.dumps({
        "aac_init_timestamp": int(time.time()),
        "aacjid": new_uuid(),
        "aaccs": base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii"),
    })


def parse_aac_from_response(response_json_str: str) -> Optional[str]:
    """
    Extract the server-generated aac JSON string from a Bloks response.
    Returns the raw JSON string (e.g. '{"aac_init_timestamp":...}') or None.

    The aac is buried inside the Bloks lisp payload. Pattern observed:
      "aac":"{\"aac_init_timestamp\":<ts>,\"aacjid\":\"...\",\"aaccs\":\"...\"}"
    """
    import re
    # Pattern 1: straightforward JSON field
    m = re.search(r'"aac"\s*:\s*"(\{[^"\\]*(?:\\.[^"\\]*)*\})"', response_json_str)
    if m:
        try:
            candidate = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
            json.loads(candidate)  # validate
            return candidate
        except Exception:
            pass

    # Pattern 2: escaped inside bloks lisp
    m = re.search(r'\\"aac\\":\\"(\\{[^\\"]*\\})\\"', response_json_str)
    if m:
        try:
            candidate = m.group(1).replace('\\"', '"')
            json.loads(candidate)
            return candidate
        except Exception:
            pass

    return None


# ─── Session object ────────────────────────────────────────────────────────────

class Session:
    """
    Encapsulates stable per-install IDs and per-attempt ephemeral IDs.

    Stable (survive across login attempts, same as a real device install):
      device_id        — app-scope-id-header, device_id in server_params
      family_device_id — x-zero-f-device-id, x-fb-friendly-name UA FBDI field

    Per-attempt (reset on each new login flow):
      waterfall_id     — stable across all 3 stages of one login attempt
      conn_uuid        — x-fb-conn-uuid-client (per TCP session; we refresh per attempt)
    """

    def __init__(
        self,
        device_id: Optional[str] = None,
        family_device_id: Optional[str] = None,
    ):
        self.device_id = device_id or new_uuid()
        self.family_device_id = family_device_id or new_uuid()
        self.waterfall_id: Optional[str] = None
        self.conn_uuid: Optional[str] = None

    def new_attempt(self) -> None:
        """Call before starting a new login flow."""
        self.waterfall_id = new_uuid()
        self.conn_uuid = new_conn_uuid()

    def __repr__(self) -> str:
        return (
            f"Session(device_id={self.device_id!r}, "
            f"family_device_id={self.family_device_id!r}, "
            f"waterfall_id={self.waterfall_id!r})"
        )
