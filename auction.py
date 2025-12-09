"""
Auction class for privacy-preserving sealed-bid auction

This module implements the main Auction class that coordinates the auction process,
including bidder registration, commitment verification, and MPC-based winner determination.
"""

from MPC.secretsharing import P
import commitments
import zkproofs
import MPC.secretsharing as secretshare_module
import MPC.mpc as mpc_module


class Auction:
    """
    Main auction class that manages the sealed-bid auction process.
    
    Attributes:
        p: The modulus used for secret sharing (imported from secretsharing.py)
        bidders: Dictionary to store valid bidder data
        commitment_module: Imported commitments.py module
        zk_module: Imported zkproofs.py module
        secretshare_module: Imported secretsharing.py module
        mpc_module: Imported mpc.py module
    """
    
    def __init__(self):
        """
        Initialize the Auction instance.
        """
        self.p = P
        self.bidders = {}
        self.commitment_module = commitments
        self.zk_module = zkproofs
        self.secretshare_module = secretshare_module
        self.mpc_module = mpc_module
    
    def register_bidder(self, bidder_id, bid, randomness, shares, commitment, proof):
        """
        Register a bidder with their bid information.
        
        Verifies the Pedersen commitment and ZK range proof before storing.
        Validates that shares are properly formatted (length 3 for 3 MPC servers).
        If either verification fails or shares are malformed, the bidder is rejected.
        
        Args:
            bidder_id: Unique identifier for the bidder
            bid: The bid value
            randomness: Randomness used in the commitment
            shares: Secret shares of the bid (must be length 3 for 3 MPC servers)
            commitment: The commitment to the bid
            proof: Zero-knowledge proof for the bid
            
        Returns:
            bool: True if bidder is accepted, False if rejected
            
        Raises:
            ValueError: If shares are malformed (not length 3)
        """
        # Step 1: Validate shares format (must be length 3 for 3 MPC servers)
        try:
            if len(shares) != 3:
                raise ValueError(f"Shares must have length 3 for 3 MPC servers, got length {len(shares)}")
        except TypeError:
            raise ValueError("Shares must be iterable (list, tuple, etc.)")
        
        # Step 2: Verify Pedersen commitment
        commitment_valid = commitments.verify_commitment(commitment, bid, randomness)
        if not commitment_valid:
            return False
        
        # Step 3: Verify ZK range proof
        # Extract Bmax from proof, or use default MAX_BID if not present
        Bmax = proof.get('Bmax', zkproofs.MAX_BID)
        proof_valid = zkproofs.verify_range_proof(commitment, proof, Bmax)
        if not proof_valid:
            return False
        
        # Step 4: Store only shares (not bids directly) if all verifications pass
        self.bidders[bidder_id] = {
            "shares": shares
        }
        
        return True
    
    def run_auction(self):
        """
        Run the auction to determine the winner using MPC.
        
        Gathers all valid bidders and their shares, then uses MPC to find the
        maximum bid without revealing any non-winning bids.
        
        Returns:
            tuple: (winner_id, winning_bid) where:
                - winner_id: The ID of the winning bidder
                - winning_bid: The winning bid amount (only this bid is revealed)
                
        Raises:
            ValueError: If no bidders are registered
        """
        # Step 1: Gather all valid bidders and their shares
        if not self.bidders:
            raise ValueError("No bidders registered for the auction")
        
        # Step 2: Build data structure: list of (index, shares) tuples
        # where shares is [s1, s2, s3] for each bidder
        # We use indices to track order, then map back to bidder_ids
        bidder_ids_list = list(self.bidders.keys())
        bidders_shares = []
        
        for index, bidder_id in enumerate(bidder_ids_list):
            shares = self.bidders[bidder_id]["shares"]
            # Ensure shares is in the correct format (tuple or list of 3 elements)
            if isinstance(shares, (list, tuple)) and len(shares) == 3:
                # Use index as temporary bidder_id for mpc_argmax
                bidders_shares.append((index, shares))
        
        if not bidders_shares:
            raise ValueError("No valid bidders with properly formatted shares")
        
        # Step 3: Call mpc_module.mpc_argmax to find winner
        # This returns (index, winning_bid) where index is the position in our list
        # Only the winning bid is revealed; all other bids remain secret
        index, winning_bid = self.mpc_module.mpc_argmax(bidders_shares, self.p)
        
        # Step 4: Extract winner_id from the index
        winner_id = bidder_ids_list[index]
        
        # Step 5: Return the winner information
        # Only the winning bid is revealed; all other bids remain secret
        return (winner_id, winning_bid)

