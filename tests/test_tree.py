import pytest

from merkle import MerkleTree, proof_size


def tree(n=8):
    return MerkleTree([f"tx{i}" for i in range(n)])


def test_root_is_deterministic_and_order_sensitive():
    assert tree(8).root_hex() == tree(8).root_hex()
    reordered = MerkleTree([f"tx{i}" for i in [1, 0, 2, 3, 4, 5, 6, 7]])
    assert reordered.root_hex() != tree(8).root_hex()


def test_every_leaf_verifies():
    t = tree(8)
    for index, leaf in enumerate(t.leaves):
        proof = t.proof(index)
        assert t.verify(leaf, index, proof)
        assert t.verify(t.leaves[index].decode(), index, proof)


def test_tampering_with_a_leaf_is_detected():
    t = tree(8)
    proof = t.proof(3)
    assert t.verify(b"tx3", 3, proof)
    assert not t.verify(b"tx3-tampered", 3, proof)


def test_tampering_with_the_proof_is_detected():
    t = tree(8)
    proof = t.proof(2)
    bad = list(proof)
    level, sibling = bad[0]
    bad[0] = (level, sibling[:-1] + bytes([sibling[-1] ^ 0xFF]))
    assert not t.verify(b"tx2", 2, bad)


def test_single_leaf_tree():
    t = MerkleTree(["only"])
    assert len(t) == 1 and t.depth == 0
    assert t.verify("only", 0, [])
    assert not t.verify("other", 0, [])


def test_odd_leaf_count_promotes_the_last_node():
    t = tree(5)
    assert t.depth == 3
    for index, leaf in enumerate(t.leaves):
        assert t.verify(leaf, index, t.proof(index))
    assert not t.verify(b"tx0", 0, t.proof(1))       # leaf 0 checked against the proof for leaf 1
    assert t.verify(b"tx4", 4, t.proof(4))           # the promoted last node


def test_proof_size_matches_the_depth():
    for n in (1, 2, 3, 4, 5, 8, 9, 100):
        t = tree(n)
        assert len(t.proof(0)) == proof_size(n)
    assert proof_size(100) == 7


def test_proof_index_mismatch_fails():
    t = tree(8)
    assert t.verify(b"tx1", 1, t.proof(1))
    assert not t.verify(b"tx1", 2, t.proof(1))
    assert not t.verify(b"tx1", 1, t.proof(2))


def test_validation():
    with pytest.raises(ValueError):
        MerkleTree([])
    with pytest.raises(TypeError):
        MerkleTree("abc")
    with pytest.raises(IndexError):
        tree(4).proof(9)
    assert tree(4).verify(b"tx0", 99, []) is False   # index outside the tree
    with pytest.raises(ValueError):
        proof_size(0)
