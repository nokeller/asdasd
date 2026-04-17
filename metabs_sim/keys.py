"""
metabs_sim/keys.py
------------------
Hardcoded RSA public keys used by Meta Business Suite v548.0.0.62.107
for #PWD_ENC:2 password encryption.

Provenance
----------
KEY_125_PEM  (2048-bit RSA, key_id=125)
    Source: Frida hook on com.facebook.cryptopub.CryptoPubNative.encrypt()
    The hook prints arg[0]=key_id, arg[1]=pem, arg[2]=plaintext, arg[3]=timestamp.
    Confirmed by three independent captures:
      - capture-example.log (ts=1776386351, pw=FinalVerifyPW_9988, 18 chars)
      - flow 19 in flows.mitm  (ts=1776424076, 9-char password, blob=297 bytes)
      - flow 41 in flows.mitm  (ts=1776424331, 20-char password, blob=308 bytes)
    All three blobs have [1]=0x7d=125 confirming key_id.

KEY_MOBILECONFIG_PEM  (4096-bit RSA, key_id unknown)
    Source: POST b-graph.facebook.com/mobileconfig response, config 1508, field k=5
    Broadcast after successful login (flows 56-57 in the 224-flow capture session).
    This is an alternate/backup key; the app uses KEY_125 for normal logins.
"""

# key_id=125 — 2048-bit RSA
# blob byte [1] = 0x7d = 125 in all captured encryptions
KEY_125_ID: int = 125
KEY_125_PEM: str = """\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv8V7heA5dNOg3YTTxeVc
iOeQAI96V5MzoRNmbwWNRZEow1D17ij55xqVQsKUfDH8cODPiGca8KHEzh37BlbI
d5qT831BgSGUyPtDltLwH6M9agRvVSQnAFr/kM1rUNzmpVRNWx76glc8W1oQSWmu
hkV6uAnepafvgkJlxMzO1/lMnKW7cnnG2EoV/YgJj5Jp+4PWmztOYTx3ecmtEiez
cpCoKrGMh8l+3nN5QZZvUqmG0YicJ5W/DFT7WTTe5ARu4KB3tC0fKzlPzcaTEHhi
FQThWSs1AHHAqAOGIVNkq61sOFkwojeJI6FB5RlX4nYGnbPKjTDdydPJJ55+fwek
EwIDAQAB
-----END PUBLIC KEY-----"""

# Alternate 4096-bit key from mobileconfig config 1508, field k=5
# key_id not explicitly present in the mobileconfig fields;
# the primary key_id=125 key should be preferred.
KEY_MOBILECONFIG_PEM: str = """\
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAwCIWTPOtF2eMq6rQ07DV
epVlYWwN1D+bfS1m/yVzUXXqiMM5I/Hc8lrZaqlCrlL38y4zv+1mQO2PaiwVTZeC
HmpSOqo477xZm2oiCq3GlhEABAImFoX0PPM/5FopRrS+DR+AR/0n9rwHONZt1Dcg
nYnmIXoK6YqohGuZytAhRevlkGBDotJUHVZhjxnq50X52pvXF3Bqtei6sszb3tPc
T3ciJU91P4tCVnwSn4pLcMZGGS2HeoXlv/qzZDjNgaBqVcYWT7Iq7Db2mLqlmegD
L/etQHiV7d3NZfq40LYxvwHeMso1nsRYxIN212fn5FzvJHUQouaTU6IvpXHSX2hN
Nr3a/s/cBHe2YXV7/eelbp6CDOMpWmSMWfShHzNJoU/IhqGv9FIABgV46SPgKtkc
T+ltnzEcwFVtd3J8+bWEh/xG6RkpJF287k3Nx3aqPmolBu6hvRfT1f8WfdP7p9II
1bqV8YGFJkp/U5dTHOHignC29HdkqlWtyY8VvBHjMclHEDZcOZAu8TIsnR2MkyCA
WcrjDEBN/dCb93lJtey+FT4uAx58+vfrlnwU+mXD9s6KLX/VyWQE28DAxzFicy/w
ts3mHSP1omKVm3rE7NLcC35vhQNmrJG//V7givw7qk+0fVty/+EOa2V2Cydt4wX0
7bPf87e0Ov5z/f5GAUDCaDUCAwEAAQ==
-----END PUBLIC KEY-----"""
