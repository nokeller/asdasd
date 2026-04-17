# Meta Business Suite v548.0.0.62.107 — CAA Login Wire Protocol

Research summary. All claims are backed by:
- 224 captured HTTPS flows (`flows.mitm`, April 2026) from the app running
  on an Android 11 x86_64 emulator with `libstartup.so` SSL verification
  patched and mitmproxy system CA installed.
- Frida hooks on `LX/1Cy.A03`, `CryptoPubNative.encrypt`, `PasswordCredentials.<init>`.
- Smali disassembly of 16 classes dex files from `metabs-patched.apk`.
- Official Meta open-source reference: `projectaria_tools` (Apache-2.0).

---

## Endpoint

All three login-stage calls go to the same endpoint:

```
POST https://b-graph.facebook.com/graphql
Content-Type: application/x-www-form-urlencoded
Content-Encoding: gzip                   ← body is gzip-compressed
```

The OAuth bearer is the **Meta Business Suite app token**, hardcoded into
the APK and shared by every install:

```
Authorization: OAuth 121876164619130|1ab2c5c902faedd339c14b2d58e929dc
```

---

## Full Static Header Set (flow 19 — send_login_request)

Items marked `[dyn]` change per session.

```
x-fb-request-analytics-tags: {"network_tags":{"product":"121876164619130","request_category":"graphql","purpose":"fetch","retry_attempt":"0"},"application_tags":"graphservice"}
x-fb-connection-type:        dummy
x-zero-f-device-id:          <family_device_id>        [dyn — UUIDv4, stable per install]
app-scope-id-header:         <device_id>               [dyn — UUIDv4, stable per install]
authorization:               OAuth 121876164619130|1ab2c5c902faedd339c14b2d58e929dc
x-zero-eh:                   664c0faaac849cb891d0a261fbb72a12  (hex32, stable per install)
content-encoding:            gzip
x-fb-sim-hni:                310260   (US/T-Mobile default SIM)
x-zero-state:                unknown
user-agent:                  [FBAN/PAAA;FBAV/548.0.0.62.107;FBDM/{density=2.75,width=1080,height=2072};FBLC/en_US;FBBV/931278833;FB_FW/2;FBSN/Android;FBDI/<family_device_id>;FBCR/Android;FBMF/Google;FBBD/google;FBDV/sdk_gphone_x86_64;FBSV/11;FBCA/armeabi-v7a:armeabi;]
x-fb-friendly-name:          com.bloks.www.bloks.caa.login.async.send_login_request
x-fb-net-hni:                310260
x-graphql-client-library:    graphservice
x-graphql-request-purpose:   fetch   (absent for process_client_data_and_redirect)
content-type:                application/x-www-form-urlencoded
x-tigon-is-retry:            False
accept-encoding:             gzip, deflate
x-fb-http-engine:            Tigon/Liger
x-fb-client-ip:              True
x-fb-server-cluster:         True
x-fb-conn-uuid-client:       <base64(16 random bytes)>  [dyn — new per TCP session]
```

`FBAN` is `PAAA` (Pages-App-Android) for Meta Business Suite.
Katana (Facebook) would be `FB4A`, Messenger `MESSENGER`, Instagram `Instagram`.

---

## Login Stages

| Stage | `fb_api_req_friendly_name` | `client_doc_id` | `fb_api_analytics_tags` | `purpose` |
|---|---|---|---|---|
| 1 | `FbBloksActionRootQuery-com.bloks.www.bloks.caa.login.process_client_data_and_redirect` | `119940804212625591581274488267` | `["GraphServices"]` | **absent** |
| 2 | `FbBloksAppRootQuery - com.bloks.www.caa.login.login_homepage` | `1053734619718232265982367987` | `["surfaces.fb.GraphServiceEmitter","GraphServices"]` | `fetch` |
| 3 | `com.bloks.www.bloks.caa.login.async.send_login_request` | `119940804212625591581274488267` | `["GraphServices"]` | `fetch` |
| 4 (2FA) | `com.bloks.www.two_step_verification.verify_code.async` | `119940804212625591581274488267` | `["GraphServices"]` | `fetch` |

**Stage 1 Note:** The `purpose` field in the form body AND in
`x-fb-request-analytics-tags.network_tags.purpose` is **absent / "none"** for
`process_client_data_and_redirect`. All other stages use `"fetch"`.

---

## Form Body Common Fields

```
method                  post
pretty                  false
format                  json
server_timestamps       true
locale                  en_US
purpose                 fetch       (absent for stage 1)
fb_api_req_friendly_name  <stage name>
fb_api_caller_class     graphservice
client_doc_id           <stage doc id>
fb_api_client_context   {"is_background":false}
variables               <JSON string; see per-stage layout below>
fb_api_analytics_tags   <JSON array; see table above>
client_trace_id         <UUIDv4, fresh per request>
```

---

## Password Encryption — `#PWD_ENC:2`

### Wire format

```
#PWD_ENC:2:<unix_seconds>:<standard_base64_blob>
```

### Blob binary layout

```
offset  size   field
──────  ────   ─────────────────────────────────────────────────────────
  0      1     format_version          = 0x01
  1      1     key_id                  (byte; 125 = 0x7d in all captures)
  2     12     iv                      (random AES-GCM 96-bit nonce)
 14      2     aes_key_ct_len_LE       (uint16 LE = RSA modulus bytes; 256 for RSA-2048)
 16      N     aes_key_ct              (RSA-wrapped 32-byte AES key)
 16+N   16     aes_gcm_tag             (GCM authentication tag — before ciphertext)
 32+N   rest   aes_gcm_ciphertext      (encrypted UTF-8 password)
```

Verified length: `1+1+12+2+N+16+len(password) == blob_len`
- flow 19: pw=9  → blob=297 bytes ✓
- flow 41: pw=20 → blob=308 bytes ✓
- capture-example: pw=18 → blob=306 bytes ✓

### Algorithm

Confirmed from Frida hook on `com.facebook.cryptopub.CryptoPubNative.encrypt(int, String, String, String)`:
- arg[0] = key_id (125)
- arg[1] = RSA public key PEM
- arg[2] = plaintext password
- arg[3] = unix timestamp as decimal string **= AES-GCM AAD**

```python
aes_key = get_random_bytes(32)          # AES-256
iv      = get_random_bytes(12)          # GCM 96-bit nonce
ts_str  = str(int(time.time()))         # unix timestamp

cipher  = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
cipher.update(ts_str.encode('utf-8'))   # AAD = timestamp string
ct, tag = cipher.encrypt_and_digest(password.encode('utf-8'))

rsa_ct  = PKCS1_v1_5.new(RSA.import_key(pub_key_pem)).encrypt(aes_key)
#          ^^^ PKCS1v15, NOT OAEP

blob    = bytes([1, key_id]) + iv + struct.pack('<H', len(rsa_ct)) + rsa_ct + tag + ct
field   = f"#PWD_ENC:2:{ts_str}:{base64.b64encode(blob).decode()}"
#                                  ^^^^^^^^^^^^^^^^^^^
#                          STANDARD base64 (has +, /, =) — NOT urlsafe
```

### RSA Public Key for key_id=125

2048-bit key. Extracted from Frida hook output in `driver-stdout-example.log`.

```
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv8V7heA5dNOg3YTTxeVc
iOeQAI96V5MzoRNmbwWNRZEow1D17ij55xqVQsKUfDH8cODPiGca8KHEzh37BlbI
d5qT831BgSGUyPtDltLwH6M9agRvVSQnAFr/kM1rUNzmpVRNWx76glc8W1oQSWmu
hkV6uAnepafvgkJlxMzO1/lMnKW7cnnG2EoV/YgJj5Jp+4PWmztOYTx3ecmtEiez
cpCoKrGMh8l+3nN5QZZvUqmG0YicJ5W/DFT7WTTe5ARu4KB3tC0fKzlPzcaTEHhi
FQThWSs1AHHAqAOGIVNkq61sOFkwojeJI6FB5RlX4nYGnbPKjTDdydPJJ55+fwek
EwIDAQAB
-----END PUBLIC KEY-----
```

A second 4096-bit key is broadcast post-login via `POST b-graph.facebook.com/mobileconfig`
response, config `1508`, field `k=5`. See `metabs_sim/keys.py`.

---

## AAC Blob (Account Access Context)

Generated client-side for `process_client_data_and_redirect`, echoed back by
server and passed into `send_login_request`.

```json
{
  "aac_init_timestamp": 1776424316,
  "aacjid": "60c57a9f-02f0-4648-b73a-4ecba35d6ae6",
  "aaccs":  "4HOHp0YziCE21eoLH4MsxgLgFh7ypgBmDl6VtRXNzsE"
}
```

- `aac_init_timestamp` — `int(time.time())`
- `aacjid` — UUIDv4
- `aaccs` — `base64url(os.urandom(32))` **without padding** (`=` stripped)
  Note: uses BASE64URL here (has `-` and `_`), unlike the `#PWD_ENC:2` blob
  which uses standard base64.

The whole AAC is passed as a **JSON string** inside `client_input_params.aac`,
not as a nested object.

---

## Client-Generated IDs

| ID | Lifetime | Algorithm |
|---|---|---|
| `device_id` | install-stable | UUIDv4 |
| `family_device_id` | install-stable (cross-Meta-app) | UUIDv4 |
| `waterfall_id` | per login attempt | UUIDv4 |
| `qpl_join_id` | per stage-1 request | UUIDv4 |
| `client_trace_id` | per request | UUIDv4 |
| `x-fb-conn-uuid-client` | per TCP session | `base64(os.urandom(16))` standard |
| `INTERNAL__latency_qpl_instance_id` | per request | `random(14-15 digits) * 250` |
| `aac.aac_init_timestamp` | per stage-1 call | `int(time.time())` |
| `aac.aacjid` | per stage-1 call | UUIDv4 |
| `aac.aaccs` | per stage-1 call | `base64url(os.urandom(32))` no padding |
| `username_text_input_id` / `password_text_input_id` | per request | `<6-char base36>:84` / `:85` |

---

## Two-Factor Flow

When `send_login_request` returns with `two_step_verification_context` in the
Bloks payload, submit the 2FA code:

```
POST https://b-graph.facebook.com/graphql
x-fb-friendly-name: com.bloks.www.two_step_verification.verify_code.async
client_doc_id: 119940804212625591581274488267
```

`variables.params.params` (same double-nested JSON as stage 3):
```json
{
  "client_input_params": {
    "code": "<6-digit TOTP or SMS>",
    "should_trust_device": 1,
    "auth_secure_device_id": "",
    "block_store_machine_id": "",
    "cloud_trust_token": null,
    "network_bssid": null,
    "machine_id": ""
  },
  "server_params": {
    "INTERNAL__latency_qpl_marker_id": 36707139,
    "INTERNAL__latency_qpl_instance_id": <fresh>,
    "device_id": null,
    "spectra_reg_login_data": null,
    "challenge": "totp",
    "two_step_verification_context": "<token from send_login_request>",
    "flow_source": "two_factor_login"
  }
}
```

---

## Response Parsing

All responses are HTTP 200. The outcome is in the Bloks lisp payload.

| Outcome | Bloks signature |
|---|---|
| Success (no 2FA) | `fom 15942 35 "{\"session_key\":...,\"access_token\":...}"` |
| 2FA required | string `two_step_verification_context` present + base64url token |
| Bad credentials | `fom 13799 40 "Wrong Credentials"` |
| Checkpoint | `fom 15929` or string `checkpoint_url` |
| Rate limited | `fom 13755` or string `"Too many"` |

### Success session JSON (from flow 48 — 2FA success)

```json
{
  "session_key": "5.yYZYosH7WH-IXA.1776424356.7-61572328957569",
  "uid": 61572328957569,
  "secret": "0f0d2cde356feb2786ef819e8af516de",
  "access_token": "EAABu2IFZCq3oBRAKGutCAiJrzK7R2Y8UvG0lY2DAlagsZBMw0Rh...",
  "machine_id": "pBXiaaoQMC73iYaCtZ5FlDNc",
  "is_account_confirmed": true,
  "is_msplit_account": false,
  "credential_type": "two_factor"
}
```

For accounts without 2FA, `credential_type` is `"password"` and the same
shape is returned directly from `send_login_request`.

---

## Smali / Native References

| Class | Role |
|---|---|
| `LX/1Cy` | `#PWD_ENC:<n>` string composer. `A03(String, LX/1Cy, LX/9zo)` is the entry point. Hardcoded fallback PEM in `<clinit>` (key_id=41). |
| `Lcom/facebook/cryptopub/CryptoPubNative` | JNI wrapper. `encrypt(I keyId, String pem, String plaintext, String timestamp_decimal) -> byte[]` returns the binary blob. Merged into `libcoldstart.so` via Superpack. |
| `Lcom/facebook/account/login/encryption/protocol/PasswordEncryptionKeyFetchResult` | POJO for `/pwd_key_fetch` response: `public_key`, `key_id`, `seconds_to_live`. |
| `LX/0Hs` | `AuthOperations` — dispatches BlueService ops including `pwd_key_fetch`. |
| `proxygen::SSLVerification::verifyWithMetrics` | The SSL pinning function in `libstartup.so`. Patched to always return 1 to allow mitmproxy capture. |

---

## TLS Stacks

Meta BS uses three independent TLS stacks:

| Stack | Library | Users |
|---|---|---|
| 1 | `HttpsURLConnection` / OkHttp | Facebook Android SDK (`graph.facebook.com`) |
| 2 | Conscrypt BoringSSL (`libssl.so`) | `SSLSocketFactory` default callers |
| 3 | Meta's own BoringSSL in `libstartup.so` | Everything important: `b-graph.facebook.com`, login, `/pwd_key_fetch`, Tigon/Liger |

Stacks 1+2 honour the system CA store. Stack 3 hard-pins Meta's own roots.
Capture requires patching `proxygen::SSLVerification::verifyWithMetrics` in
`libstartup.so` to unconditionally return 1, plus installing the mitmproxy CA
into the system store.
