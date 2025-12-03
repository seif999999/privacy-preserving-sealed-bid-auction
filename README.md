# Cryptography Layer for Sealed-Bid Auction

This module provides the cryptographic foundation for a privacy-preserving sealed-bid auction system using **Pedersen commitments** and **zero-knowledge range proofs**.

## Overview

The sealed-bid auction system ensures bid privacy and integrity through cryptographic commitments and proofs:

- **Pedersen Commitments**: Allow bidders to commit to their bid values without revealing them until the auction closes
- **Zero-Knowledge Range Proofs**: Enable bidders to prove their bids are within valid ranges (e.g., above minimum bid, below maximum bid) without revealing the actual bid amount

## Components

### `commitments.py`
Implements the Pedersen commitment scheme:
- `PedersenCommitment`: Class for creating and verifying commitments
- `commit()`: Create a commitment to a secret value
- `verify()`: Verify that a commitment opens to a claimed value

### `zkproofs.py`
Implements zero-knowledge range proofs:
- `ZKRangeProof`: Class for generating and verifying range proofs
- `prove_range()`: Generate a proof that a committed value is within a specified range
- `verify_range()`: Verify a range proof without learning the actual value

## Usage

```python
from commitments import PedersenCommitment
from zkproofs import ZKRangeProof

# Initialize commitment scheme
commitment_scheme = PedersenCommitment()

# Create a commitment to a bid
bid_value = 1000
commitment, randomness = commitment_scheme.commit(bid_value)

# Initialize ZK range proof
zk_proof = ZKRangeProof(commitment_scheme)

# Prove bid is in valid range (e.g., 100-10000)
proof, commitment = zk_proof.prove_bid_valid(
    bid_value=bid_value,
    bid_randomness=randomness,
    min_bid=100,
    max_bid=10000
)

# Verify the proof (without learning the bid value)
is_valid = zk_proof.verify_range(commitment, proof)
```

## Requirements

See `requirements.txt` for required Python packages.

## Security Notes

This implementation provides a foundation for sealed-bid auctions. For production use:
- Use proper elliptic curve groups instead of modular arithmetic
- Implement full zero-knowledge proof protocols (e.g., Bulletproofs, zk-SNARKs)
- Add proper randomness generation using cryptographically secure random number generators
- Implement additional security measures for the auction protocol

