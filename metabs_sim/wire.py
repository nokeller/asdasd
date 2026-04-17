"""
metabs_sim/wire.py
------------------
HTTP request builders for each login stage.

All request shapes are derived verbatim from 224 captured flows
(flows.mitm, April 2026) from Meta Business Suite v548.0.0.62.107
running on an Android 11 x86_64 emulator with patched libstartup.so
and mitmproxy system CA installed.

Endpoint for ALL login stages:
  POST https://b-graph.facebook.com/graphql
  Content-Type: application/x-www-form-urlencoded
  Content-Encoding: gzip  (body MUST be gzip-compressed)

App OAuth token (hardcoded in APK, shared across all installs):
  OAuth 121876164619130|1ab2c5c902faedd339c14b2d58e929dc
"""

import gzip
import json
import uuid
import urllib.parse
from typing import Optional, Dict, Any

import requests

from .ids import Session, new_uuid, new_qpl_instance_id, new_input_id_prefix, gen_aac_local, parse_aac_from_response
from .crypto import encrypt_password
from .keys import KEY_125_ID, KEY_125_PEM

# ─── Constants ─────────────────────────────────────────────────────────────────

GRAPHQL_URL = "https://b-graph.facebook.com/graphql"
APP_OAUTH   = "OAuth 121876164619130|1ab2c5c902faedd339c14b2d58e929dc"

# bloks_versioning_id — changes with app updates; value from v548.0.0.62.107
BLOKS_VERSION = "2ef6c9cc1a0e0d9f81c48526f85fcd503fe159614459a7a7c6f5c012303a939c"

OFFLINE_EXP_GROUP = "caa_iteration_v6_perf_fb_2"
QPL_MARKER_ID     = 36707139   # constant across all captured flows

# SIM card details from the emulator's default SIM (US / T-Mobile)
SIM_HNI = "310260"

# Zero-rating header — derived from zero-rating config, stable per device install.
# Captured value used as hardcoded default.
ZERO_EH = "664c0faaac849cb891d0a261fbb72a12"


# ─── Shared nt_context ─────────────────────────────────────────────────────────

def _nt_context() -> Dict[str, Any]:
    return {
        "using_white_navbar": True,
        "theme_params": [
            {"value": ["three_neutral_gray"], "design_system_name": "XMDS"},
            {"value": [], "design_system_name": "FDS"},
        ],
        "styles_id": "ad0aa977ac15097d82af789e391d5c24",
        "is_flipper_enabled": False,
        "pixel_ratio": 3,
        "is_push_on": True,
        "debug_tooling_metadata_token": None,
        "bloks_version": BLOKS_VERSION,
    }


# ─── Header builder ────────────────────────────────────────────────────────────

def _headers(
    friendly_name: str,
    family_device_id: str,
    device_id: str,
    conn_uuid: str,
    purpose: Optional[str] = "fetch",
    analytics_purpose: str = "fetch",
) -> Dict[str, str]:
    """
    Build the full HTTP header set matching the captured flows.
    Items marked [dyn] change per session; the rest are static.
    """
    ua = (
        f"[FBAN/PAAA;FBAV/548.0.0.62.107;"
        f"FBDM/{{density=2.75,width=1080,height=2072}};"
        f"FBLC/en_US;FBBV/931278833;FB_FW/2;FBSN/Android;"
        f"FBDI/{family_device_id};"         # [dyn]
        f"FBCR/Android;FBMF/Google;FBBD/google;"
        f"FBDV/sdk_gphone_x86_64;FBSV/11;FBCA/armeabi-v7a:armeabi;]"
    )

    analytics_tags = json.dumps({
        "network_tags": {
            "product": "121876164619130",
            "request_category": "graphql",
            "purpose": analytics_purpose,
            "retry_attempt": "0",
        },
        "application_tags": "graphservice",
    })

    h = {
        "x-fb-request-analytics-tags": analytics_tags,
        "x-fb-connection-type":         "dummy",
        "x-zero-f-device-id":           family_device_id,   # [dyn]
        "app-scope-id-header":          device_id,           # [dyn]
        "authorization":                APP_OAUTH,
        "x-zero-eh":                    ZERO_EH,
        "content-encoding":             "gzip",
        "x-fb-sim-hni":                 SIM_HNI,
        "x-zero-state":                 "unknown",
        "user-agent":                   ua,
        "x-fb-friendly-name":           friendly_name,
        "x-fb-net-hni":                 SIM_HNI,
        "x-graphql-client-library":     "graphservice",
        "content-type":                 "application/x-www-form-urlencoded",
        "x-tigon-is-retry":             "False",
        "accept-encoding":              "gzip, deflate",
        "x-fb-http-engine":             "Tigon/Liger",
        "x-fb-client-ip":               "True",
        "x-fb-server-cluster":          "True",
        "x-fb-conn-uuid-client":        conn_uuid,           # [dyn]
    }
    if purpose:
        h["x-graphql-request-purpose"] = purpose
    return h


# ─── Request sender ────────────────────────────────────────────────────────────

def _post(
    session: requests.Session,
    headers: Dict[str, str],
    form: Dict[str, str],
    verbose: bool = False,
) -> str:
    """Gzip-encode the form body and POST it; return response text."""
    raw = urllib.parse.urlencode(form).encode("utf-8")
    gz  = gzip.compress(raw, compresslevel=6)

    if verbose:
        print(f"  → POST {GRAPHQL_URL}")
        print(f"    friendly: {headers.get('x-fb-friendly-name')}")
        print(f"    body raw {len(raw)} B → gz {len(gz)} B")

    resp = session.post(
        GRAPHQL_URL,
        data=gz,
        headers=headers,
        allow_redirects=False,
        timeout=30,
    )

    if verbose:
        print(f"    ← HTTP {resp.status_code}, {len(resp.content)} B")

    resp.raise_for_status()
    return resp.text


# ─── Stage 1: process_client_data_and_redirect ────────────────────────────────

FRIENDLY_STAGE1  = "FbBloksActionRootQuery-com.bloks.www.bloks.caa.login.process_client_data_and_redirect"
DOC_ID_STAGE1    = "119940804212625591581274488267"
APP_ID_STAGE1    = "com.bloks.www.bloks.caa.login.process_client_data_and_redirect"


def stage1_process_client_data(
    sess: Session,
    http: requests.Session,
    verbose: bool = False,
) -> Optional[str]:
    """
    Stage 1 — seed the login flow, get AAC from server.

    Returns the aac JSON string (e.g. '{"aac_init_timestamp":...}')
    or a locally-generated one as fallback.

    NOTE: 'purpose' is ABSENT from form body and analytics header for this stage.
    """
    params_inner = json.dumps({
        "is_from_logged_out":       False,
        "logged_out_user":          "",
        "qpl_join_id":              new_uuid(),
        "waterfall_id":             sess.waterfall_id,
        "logged_out_identifier":    None,
        "logout_source":            "",
        "is_platform_login":        True,
        "offline_experiment_group": OFFLINE_EXP_GROUP,
        "is_lop_frictionless_login":        False,
        "show_internal_settings":           False,
        "last_auto_login_time":             0,
        "use_auto_login_interstitial":      True,
        "encrypted_msisdn":                 "",
        "last_lvb_attempt_time":            0,
        "device_id":                        sess.device_id,
        "is_lop_no_password_login":         False,
        "machine_id":                       "",
        "feed_shared_source_app":           "",
        "target_account_for_auto_login_for_device_sharers_in_switcher": None,
        "auto_login_interstitial_experiment_group_name": "",
        "referrer":                         "",
        "family_device_id":                 sess.family_device_id,
        "last_auto_lvb_attempt_time":       0,
        "disable_recursive_auto_login_interstitial": True,
        "launched_url":                     None,
        "bpl_failure_logged_out_identifier": None,
        "headers_infra_flow_id":            "",
        "lop_target_recipient_id":          None,
        "disable_auto_login":               False,
        "account_list":                     [],
        "blocked_uid":                      [],
        "device_emails":                    [],
        "openid_tokens":                    {},
        "sim_phone_numbers":                [],
        "INTERNAL_INFRA_THEME":             "THREE_NEUTRAL_GRAY",
        "lvb_tokens":                       {},
        "custom_data_lvb":                  {},
    })

    variables = {
        "params": {
            "params":              params_inner,
            "bloks_versioning_id": BLOKS_VERSION,
            "app_id":              APP_ID_STAGE1,
        },
        "scale":      "3",
        "nt_context": _nt_context(),
    }

    form = {
        "method":                 "post",
        "pretty":                 "false",
        "format":                 "json",
        "server_timestamps":      "true",
        "locale":                 "en_US",
        # NOTE: 'purpose' deliberately omitted here
        "fb_api_req_friendly_name": FRIENDLY_STAGE1,
        "fb_api_caller_class":    "graphservice",
        "client_doc_id":          DOC_ID_STAGE1,
        "fb_api_client_context":  json.dumps({"is_background": False}),
        "variables":              json.dumps(variables),
        "fb_api_analytics_tags":  json.dumps(["GraphServices"]),
        "client_trace_id":        new_uuid(),
    }

    hdrs = _headers(
        friendly_name=FRIENDLY_STAGE1,
        family_device_id=sess.family_device_id,
        device_id=sess.device_id,
        conn_uuid=sess.conn_uuid,
        purpose=None,                  # no x-graphql-request-purpose header
        analytics_purpose="none",      # network_tags.purpose = "none"
    )

    text = _post(http, hdrs, form, verbose=verbose)

    aac = parse_aac_from_response(text)
    if aac is None:
        aac = gen_aac_local()
        if verbose:
            print("  [stage1] server AAC not found, using locally generated")
    else:
        if verbose:
            print(f"  [stage1] got server AAC: {aac[:60]}…")
    return aac


# ─── Stage 3: send_login_request ──────────────────────────────────────────────

FRIENDLY_STAGE3  = "com.bloks.www.bloks.caa.login.async.send_login_request"
DOC_ID_STAGE3    = "119940804212625591581274488267"   # same as stage 1
APP_ID_STAGE3    = "com.bloks.www.bloks.caa.login.async.send_login_request"


def stage3_send_login(
    sess: Session,
    http: requests.Session,
    contact_point: str,
    pwd_enc: str,
    aac: str,
    try_num: int = 1,
    verbose: bool = False,
) -> dict:
    """
    Stage 3 — submit credentials.

    contact_point : email OR bare phone (e.g. '61572328957569', no '+')
    pwd_enc       : #PWD_ENC:2 string from crypto.encrypt_password()
    aac           : JSON string from stage1_process_client_data()

    Returns dict with key 'result' one of:
      'success'          → also has 'session' dict (access_token, uid, …)
      '2fa_required'     → also has 'two_step_context' str
      'bad_credentials'
      'checkpoint'
      'rate_limited'
      'unknown'          → also has 'raw' str
    """
    import re

    has_non_ascii = any(ord(c) > 127 for c in (contact_point + pwd_enc))
    input_prefix  = new_input_id_prefix()

    inner_params = json.dumps({
        "client_input_params": {
            "aac":                     aac,
            "sim_phones":              [""],
            "aymh_accounts":           [],
            "network_bssid":           None,
            "secure_family_device_id": "",
            "has_granted_read_contacts_permissions": 0,
            "auth_secure_device_id":   "",
            "has_whatsapp_installed":  0,
            "password":                pwd_enc,
            "sso_token_map_json_string": "",
            "block_store_machine_id":  "",
            "cloud_trust_token":       None,
            "event_flow":              "login_manual",
            "password_contains_non_ascii": "true" if has_non_ascii else "false",
            "client_known_key_hash":   "",
            "sso_accounts_auth_data":  [],
            "encrypted_msisdn":        "",
            "has_granted_read_phone_permissions": 0,
            "app_manager_id":          "",
            "should_show_nested_nta_from_aymh": 0,
            "zero_balance_state":      "",
            "login_attempt_count":     1,
            "machine_id":              "",
            "accounts_list":           [],
            "gms_incoming_call_retriever_eligibility": "client_not_supported",
            "fb_ig_device_id":         [],
            "device_emails":           [],
            "try_num":                 try_num,
            "lois_settings":           {"lois_token": ""},
            "event_step":              "home_page",
            "headers_infra_flow_id":   "",
            "openid_tokens":           {},
            "contact_point":           contact_point,
        },
        "server_params": {
            "should_trigger_override_login_2fa_action":     0,
            "is_from_logged_out":                           0,
            "should_trigger_override_login_success_action": 0,
            "login_credential_type":        "none",
            "server_login_source":          "login",
            "waterfall_id":                 sess.waterfall_id,
            "two_step_login_type":          "one_step_login",
            "login_source":                 "Login",
            "is_platform_login":            1,
            "login_entry_point":            "logged_out",
            "INTERNAL__latency_qpl_marker_id":   QPL_MARKER_ID,
            "is_from_aymh":                 0,
            "offline_experiment_group":     OFFLINE_EXP_GROUP,
            "is_from_landing_page":         0,
            "left_nav_button_action":       "NONE",
            "password_text_input_id":       f"{input_prefix}:85",
            "is_from_empty_password":       0,
            "is_from_msplit_fallback":      0,
            "ar_event_source":              "login_home_page",
            "username_text_input_id":       f"{input_prefix}:84",
            "layered_homepage_experiment_group": None,
            "device_id":                    sess.device_id,
            "login_surface":                "login_home",
            "INTERNAL__latency_qpl_instance_id": new_qpl_instance_id(),
            "reg_flow_source":              "login_home_native_integration_point",
            "is_caa_perf_enabled":          1,
            "credential_type":              "password",
            "is_from_password_entry_page":  0,
            "caller":                       "gslr",
            "family_device_id":             sess.family_device_id,
            "is_from_assistive_id":         0,
            "access_flow_version":          "pre_mt_behavior",
            "is_from_logged_in_switcher":   0,
        },
    })

    variables = {
        "params": {
            "params":              json.dumps({"params": inner_params}),
            "bloks_versioning_id": BLOKS_VERSION,
            "app_id":              APP_ID_STAGE3,
        },
        "scale":      "3",
        "nt_context": _nt_context(),
    }

    form = {
        "method":                 "post",
        "pretty":                 "false",
        "format":                 "json",
        "server_timestamps":      "true",
        "locale":                 "en_US",
        "purpose":                "fetch",
        "fb_api_req_friendly_name": FRIENDLY_STAGE3,
        "fb_api_caller_class":    "graphservice",
        "client_doc_id":          DOC_ID_STAGE3,
        "fb_api_client_context":  json.dumps({"is_background": False}),
        "variables":              json.dumps(variables),
        "fb_api_analytics_tags":  json.dumps(["GraphServices"]),
        "client_trace_id":        new_uuid(),
    }

    hdrs = _headers(
        friendly_name=FRIENDLY_STAGE3,
        family_device_id=sess.family_device_id,
        device_id=sess.device_id,
        conn_uuid=sess.conn_uuid,
        purpose="fetch",
        analytics_purpose="fetch",
    )

    text = _post(http, hdrs, form, verbose=verbose)
    return _parse_login_response(text)


# ─── Stage 4: verify_code.async (2FA) ────────────────────────────────────────

FRIENDLY_STAGE4 = "com.bloks.www.two_step_verification.verify_code.async"
DOC_ID_STAGE4   = "119940804212625591581274488267"
APP_ID_STAGE4   = "com.bloks.www.two_step_verification.verify_code.async"


def stage4_verify_2fa(
    sess: Session,
    http: requests.Session,
    two_step_context: str,
    code: str,
    challenge: str = "totp",
    verbose: bool = False,
) -> dict:
    """
    Stage 4 — submit 2FA code.

    two_step_context : token extracted from stage3 response
    code             : 6-digit string
    challenge        : 'totp' (default), 'sms', etc. — echo back what server offered
    """
    inner_2fa = json.dumps({
        "client_input_params": {
            "code":                    code,
            "should_trust_device":     1,
            "auth_secure_device_id":   "",
            "block_store_machine_id":  "",
            "cloud_trust_token":       None,
            "network_bssid":           None,
            "machine_id":              "",
        },
        "server_params": {
            "INTERNAL__latency_qpl_marker_id":   QPL_MARKER_ID,
            "INTERNAL__latency_qpl_instance_id": new_qpl_instance_id(),
            "device_id":                         None,
            "spectra_reg_login_data":            None,
            "challenge":                         challenge,
            "two_step_verification_context":     two_step_context,
            "flow_source":                       "two_factor_login",
        },
    })

    variables = {
        "params": {
            "params":              json.dumps({"params": inner_2fa}),
            "bloks_versioning_id": BLOKS_VERSION,
            "app_id":              APP_ID_STAGE4,
        },
        "scale":      "3",
        "nt_context": _nt_context(),
    }

    form = {
        "method":                 "post",
        "pretty":                 "false",
        "format":                 "json",
        "server_timestamps":      "true",
        "locale":                 "en_US",
        "purpose":                "fetch",
        "fb_api_req_friendly_name": FRIENDLY_STAGE4,
        "fb_api_caller_class":    "graphservice",
        "client_doc_id":          DOC_ID_STAGE4,
        "fb_api_client_context":  json.dumps({"is_background": False}),
        "variables":              json.dumps(variables),
        "fb_api_analytics_tags":  json.dumps(["GraphServices"]),
        "client_trace_id":        new_uuid(),
    }

    hdrs = _headers(
        friendly_name=FRIENDLY_STAGE4,
        family_device_id=sess.family_device_id,
        device_id=sess.device_id,
        conn_uuid=sess.conn_uuid,
        purpose="fetch",
        analytics_purpose="fetch",
    )

    text = _post(http, hdrs, form, verbose=verbose)
    return _parse_login_response(text)


# ─── Response parser ──────────────────────────────────────────────────────────

def _parse_login_response(text: str) -> dict:
    """
    Parse a Bloks login/2FA response.

    All responses are HTTP 200. The outcome is encoded in the Bloks lisp.

    Patterns (confirmed from captured flows):
      Success (no 2FA):  fom 15942 35 "{\"session_key\":...,\"access_token\":...}"
      2FA required:      string 'two_step_verification_context' present + base64url token
      Bad credentials:   fom 13799 40 "Wrong Credentials" 35 "Invalid username or password"
      Checkpoint:        fom 15929 or string 'checkpoint_url'
      Rate limited:      fom 13755 or "Too many"
    """
    import re

    # Stringify for flat regex matching (avoids recursive JSON unescaping)
    flat = json.dumps(json.loads(text))

    # ── Bad credentials ──
    if "Wrong Credentials" in flat or "Invalid username or password" in flat:
        return {"result": "bad_credentials"}

    # ── 2FA required ── extract the two_step_verification_context token
    # The token follows 'two_step_verification_context' in the bloks dkc:
    #   (dkc "two_step_verification_context" ... (dkc "AWSpjq..." ...))
    # In the flat JSON it appears as the value right after the key string.
    m = re.search(
        r"two_step_verification_context"          # the key
        r"(?:[^A-Za-z0-9_\-]){1,40}"              # non-token separator
        r"([A-Za-z0-9_\-]{40,})",                 # the token itself
        flat,
    )
    if m:
        return {"result": "2fa_required", "two_step_context": m.group(1)}

    # ── Success: fom 15942 35 "{...json...}" ──
    # The session JSON is triple-escaped inside the bloks payload.
    m = re.search(r"fom 15942 35 \\+\"(\{.*?\})\\+\"", flat, re.DOTALL)
    if m:
        raw_session = m.group(1)
        # Unescape — the JSON has been escaped multiple times
        for _ in range(4):
            try:
                raw_session = raw_session.encode("raw_unicode_escape").decode("unicode_escape")
            except Exception:
                break
            if raw_session.startswith("{"):
                try:
                    session = json.loads(raw_session)
                    return {"result": "success", "session": session}
                except json.JSONDecodeError:
                    pass
        # Fallback: try regex field extraction
        fields = {}
        for key in ("session_key", "access_token", "uid", "secret", "machine_id"):
            km = re.search(rf'"{key}"\s*:\s*"?([^",\\}}]+)', raw_session)
            if km:
                fields[key] = km.group(1).strip('"')
        if "access_token" in fields:
            return {"result": "success", "session": fields}

    # ── Checkpoint ──
    if "checkpoint_url" in flat or "fom 15929" in flat:
        return {"result": "checkpoint"}

    # ── Rate limited ──
    if "Too many" in flat or "fom 13755" in flat:
        return {"result": "rate_limited"}

    return {"result": "unknown", "raw": flat[:800]}
