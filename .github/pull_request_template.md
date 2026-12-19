## What changes

<!-- One or two sentences. Link the spec section or decision (D1-D20) it implements. -->

## Crypto checklist

- [ ] Every new hash, KDF, signature or AEAD input starts with a versioned domain tag from anon-fb-protocol
- [ ] Secrets (keys, plaintext, passphrases) never reach logs, errors or metrics
- [ ] Comparisons of secret values use crypto/subtle
- [ ] Randomness comes from crypto/rand only
- [ ] Parsers check exact sizes before reading, and are covered by a fuzz test
- [ ] New primitives have known-answer test vectors
- [ ] No new timestamps or sequential ids on the submission path (SR9)

## Tests

- [ ] `make vet test` passes
- [ ] `make fuzz` ran for new parsers
