"""The two encryption layers, kept strictly apart.

* :mod:`ngm` — P-256, HKDF salt ``LastPawn-MessageKeys``, AES-CTR. Protects the key
  handoff between IDS devices (SPEC Stage 8).
* :mod:`searchparty` — P-224, X9.63-KDF, AES-GCM. The per-share key that encrypts the
  actual location reports (SPEC Stage 9).

These share no helpers by design. SPEC warns explicitly against conflating them, and the
easiest way to conflate them is a "generic" ECIES function that takes a curve argument.
"""
