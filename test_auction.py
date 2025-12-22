"""
Executable demo for the Auction system.

This file now:
- Uses the real cryptographic and MPC logic from all other modules
- Runs several auction scenarios
- PRINTS the actual winner for each auction (no mocks, no expected-winner checks)
"""

import secrets

from auction import Auction
import commitments
import zkproofs
from MPC.secretsharing import P, share_value
from ecdsa import SECP256k1


def run_auction_case(case_name, bids):
    """
    Run a single auction case using real commitments, ZK proofs, and MPC,
    then print the actual winner.
    """
    auction = Auction()

    for i, bid in enumerate(bids):
        bidder_id = f"bidder_{i}"

        # Use cryptographically secure randomness for the Pedersen commitment
        randomness = secrets.randbelow(SECP256k1.order)

        # Real Pedersen commitment for this bid
        commitment = commitments.commit_bid(bid, randomness)

        # Real zero-knowledge range proof that bid is within [MIN_BID, MAX_BID]
        proof = zkproofs.generate_range_proof(bid, randomness, zkproofs.MAX_BID)

        # Real secret shares for MPC
        shares = share_value(bid, P)

        # Register the bidder using the real verification logic in Auction.register_bidder
        auction.register_bidder(bidder_id, bid, randomness, shares, commitment, proof)

    # Run the auction and PRINT the actual winner
    winner_id, winning_bid = auction.run_auction()
    print(f"{case_name}: bids={bids} -> winner_id={winner_id}, winning_bid={winning_bid}")


if __name__ == '__main__':
    # All bids must be within the valid ZK range [MIN_BID, MAX_BID]
    # as defined in zkproofs.py (MIN_BID = 1000, MAX_BID = 50000).

    # Case 1: Simple increasing bids
    run_auction_case("Case 1", [5000, 12000, 45000])

    # Case 2: Tie on the maximum bid to observe tie-breaking behavior
    run_auction_case("Case 2", [35000, 35000, 30000, 31000])

    # Case 3: More bidders with mixed bids
    run_auction_case("Case 3", [1000, 9999, 3000, 7000, 20000])
