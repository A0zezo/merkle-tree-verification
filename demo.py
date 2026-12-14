"""Proof size against payload size, and what tampering looks like."""
import time

from merkle import MerkleTree, proof_size

for count in (100, 10000):
    leaves = [f"transaction-{i}" for i in range(count)]
    t0 = time.perf_counter()
    tree = MerkleTree(leaves)
    build_ms = (time.perf_counter() - t0) * 1000
    payload_kb = sum(len(leaf) for leaf in leaves) / 1024
    proof = tree.proof(count // 2)
    proof_bytes = sum(len(h) for _, h in proof if h is not None) + 8 * len(proof)
    print(f"{count:>6} leaves: root {tree.root_hex()[:16]}..., depth {tree.depth}, "
          f"built in {build_ms:.1f} ms")
    print(f"        payload {payload_kb:.1f} KiB, proof {proof_bytes} bytes, "
          f"{len(proof)} hashes ({proof_size(count)} expected)")

print()
leaves = [f"transaction-{i}" for i in range(10000)]
tree = MerkleTree(leaves)
index = 4321
proof = tree.proof(index)
print(f"verifying leaf {index} ({leaves[index]!r})")
t0 = time.perf_counter()
for _ in range(1000):
    ok = tree.verify(leaves[index], index, proof)
print(f"  1000 verifications: {(time.perf_counter() - t0):.3f} s, valid: {ok}")
print(f"  tampered leaf verifies: {tree.verify('transaction-9999', index, proof)}")
print(f"  proof for a different index verifies: {tree.verify(leaves[index], index + 1, proof)}")

print()
print("changing one leaf changes the root, and nothing else")
original_root = tree.root_hex()
tampered = MerkleTree(leaves[:index] + ["transaction-4321-modified"] + leaves[index + 1:])
print(f"  original root {original_root[:24]}...")
print(f"  tampered root {tampered.root_hex()[:24]}...")
print(f"  roots differ: {original_root != tampered.root_hex()}")
