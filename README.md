# ietf-rfc-7677

Use this package to run SCRAM-SHA-256, the SCRAM mechanism of RFC 7677, as a client or as a server. The mechanism is `IETF.RFC.`7677`.Mechanism.sha256`; ietf-rfc-5802 holds its type, the messages and the exchange. The hash is SHA-256 of FIPS 180-4, through HMAC of ietf-rfc-2104 and PBKDF2 of ietf-rfc-8018.

## Laws

- The client and the server of the example in RFC 7677 section 3 produce its messages byte for byte.
- The mechanism's name is `SCRAM-SHA-256`. A server that offers channel binding names `SCRAM-SHA-256-PLUS` itself and passes its channel binding data to the exchange.
- Every other law is that of ietf-rfc-5802.
