"""Merkle trees: one root hash over many leaves, plus inclusion proofs.

A leaf is hashed, pairs are concatenated and hashed until one hash remains. Checking that a
leaf belongs to the tree then costs one hash per level instead of sending every leaf.
"""
from __future__ import annotations

import hashlib


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleTree:
    def __init__(self, leaves):
        if not isinstance(leaves, (list, tuple)):
            raise TypeError("leaves must be a list or tuple")
        if not leaves:
            raise ValueError("a Merkle tree needs at least one leaf")
        self.leaves = [leaf.encode() if isinstance(leaf, str) else bytes(leaf) for leaf in leaves]
        self.levels: list[list[bytes]] = [[_hash(leaf) for leaf in self.leaves]]
        while len(self.levels[-1]) > 1:
            current = self.levels[-1]
            next_level = []
            for i in range(0, len(current), 2):
                left = current[i]
                right = current[i + 1] if i + 1 < len(current) else left   # odd node promotes itself
                next_level.append(_hash_pair(left, right))
            self.levels.append(next_level)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def root_hex(self) -> str:
        return self.root.hex()

    def __len__(self):
        return len(self.leaves)

    @property
    def depth(self) -> int:
        return len(self.levels) - 1

    def proof(self, index: int):
        """Sibling hashes from the leaf up to the root, tagged with their level.

        An odd node with no sibling carries None for that level, because the tree hashed it
        with itself.
        The side is not stored: it follows from the index, which is why a proof for one
        position cannot be passed off as a proof for another.
        """
        if not 0 <= index < len(self.leaves):
            raise IndexError("leaf index out of range")
        path = []
        position = index
        for level, nodes in enumerate(self.levels[:-1]):
            sibling = position ^ 1
            if sibling < len(nodes):
                path.append((level, nodes[sibling]))
            else:
                path.append((level, None))       # odd node: the tree hashed it with itself
            position //= 2
        return path

    def verify(self, leaf, index: int, proof) -> bool:
        if not 0 <= index < len(self.leaves):
            return False
        data = leaf.encode() if isinstance(leaf, str) else bytes(leaf)
        current = _hash(data)
        for level, sibling in proof:
            if sibling is None:
                current = _hash_pair(current, current)
            elif (index >> level) & 1:           # this node sat on the right
                current = _hash_pair(sibling, current)
            else:
                current = _hash_pair(current, sibling)
        return current == self.root

    def __repr__(self):
        return f"MerkleTree(leaves={len(self.leaves)}, depth={self.depth}, root={self.root_hex()[:12]})"


def proof_size(leaf_count: int) -> int:
    """How many sibling hashes an inclusion proof needs."""
    if leaf_count < 1:
        raise ValueError("leaf_count must be at least 1")
    return max(0, (leaf_count - 1).bit_length())
