# merkle-tree-verification

Merkle trees over SHA-256: one root hash for a list of leaves, an inclusion proof per leaf, and a
verifier that recomputes the root from the leaf and the proof. Tampering with either the leaf or the
proof fails.

## Layout

```
merkle/tree.py       MerkleTree with root, proof, verify, plus proof_size
tests/test_tree.py   9 tests: every leaf verifies, tampering, odd leaf counts, index mismatch
demo.py             the runs whose output is below
```

## Run it

```
pip install -r requirements.txt
python demo.py
python -m pytest -q
```

## Real output

`python demo.py`:

```
   100 leaves: root 3d490c7265638015..., depth 7, built in 0.1 ms
        payload 1.4 KiB, proof 280 bytes, 7 hashes (7 expected)
 10000 leaves: root 643ce2ecd194d292..., depth 14, built in 9.9 ms
        payload 155.2 KiB, proof 560 bytes, 14 hashes (14 expected)

verifying leaf 4321 ('transaction-4321')
  1000 verifications: 0.007 s, valid: True
  tampered leaf verifies: False
  proof for a different index verifies: False

changing one leaf changes the root, and nothing else
  original root 643ce2ecd194d2925d2a65d9...
  tampered root 437549e9a3b705cb0055a8d7...
  roots differ: True
```

`python -m pytest -q`:

```
9 passed in 0.01s
```

## What the numbers say

- Proof size grows logarithmically while the payload grows linearly: 100 leaves (1.4 KiB of data)
  need a 280-byte proof of 7 hashes, and 10,000 leaves (155 KiB) need 560 bytes of 14 hashes.
- Building the 10,000-leaf tree takes 9.9 ms, and 1,000 verifications take 7 ms, so a verifier costs
  about 7 microseconds of hashing per leaf.
- Tampering is caught in both directions: a modified leaf fails, and so does a valid leaf checked
  against a proof for a different index, because the sides are derived from the index rather than
  stored in the proof.
- One modified leaf changes the root completely (643ce2ec... against 437549e9...), which is the
  property that makes the root worth publishing.

## Limits

- SHA-256 with a domain-separation prefix, no second-preimage hardening beyond that, no certificate
  transparency-style log.
- No sparse tree, no consistency proofs between two roots, no multi-proof batching.
- Leaves are hashed as raw bytes; a caller that concatenates fields itself can create ambiguous
  encodings.
- Odd nodes are duplicated rather than promoted unhashed, which is the common choice and also the
  one behind the historical CVE-2012-2459 style duplication attacks in other systems.
