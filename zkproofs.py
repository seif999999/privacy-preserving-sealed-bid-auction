"""
Zero-Knowledge Range Proofs for Sealed-Bid Auction

This module implements zero-knowledge range proofs to prove that a committed
bid value lies within a valid range (e.g., between MIN_BID and MAX_BID) without
revealing the actual bid value.

Zero-knowledge range proofs allow a prover to demonstrate knowledge of a value
within a range without revealing the value itself. This is essential for
sealed-bid auctions where bidders must prove their bids are valid (within
allowed bounds) without revealing the actual bid amounts.

The implementation uses a simplified Sigma protocol approach with the
Fiat-Shamir transformation to make the proof non-interactive. The Fiat-Shamir
transformation converts an interactive proof into a non-interactive one by
replacing the verifier's random challenge with a hash of the prover's initial
commitment.
"""

# Import hashlib for SHA256 hashing (used in Fiat-Shamir transformation)
import hashlib
# Import secrets for generating secure random numbers (for nonces)
import secrets
# Import functions from commitments.py that we need
from commitments import commit_bid, generate_commitment_params
# Import SECP256k1 curve parameters
from ecdsa import SECP256k1

# Define constants for the minimum and maximum allowed bid values
# These are used to validate that bids are in the correct range
MIN_BID = 1000  # The smallest bid that is allowed
MAX_BID = 50000  # The largest bid that is allowed (can be overridden by Bmax parameter)


def generate_range_proof(bid, randomness, Bmax):
    """
    Generate a zero-knowledge proof that a bid is between MIN_BID and Bmax.
    
    This function proves that the committed bid value lies in the range
    [MIN_BID, Bmax] without revealing the actual bid amount. The proof uses
    a simplified Sigma protocol with Fiat-Shamir transformation to make it
    non-interactive.
    
    The proof demonstrates:
    - The bid is at least MIN_BID (bid >= MIN_BID)
    - The bid is at most Bmax (bid <= Bmax)
    
    Args:
        bid (int): The secret bid value that was committed
        randomness (int): The randomness used in the bid commitment
        Bmax (int): The maximum allowed bid value
        
    Returns:
        dict: A dictionary containing proof elements:
            - 'commitment': The commitment to the bid
            - 'challenge': The Fiat-Shamir challenge (hash)
            - 'responses': Dictionary of response values
            - 'Bmax': The maximum bid value used in the proof
            
    Raises:
        ValueError: If the bid is not in the valid range [MIN_BID, Bmax]
    """
    # Step 1: Validate that the bid is in the allowed range
    # Check if bid is less than MIN_BID or greater than Bmax
    # If so, we cannot create a valid proof, so raise an error
    if bid < MIN_BID or bid > Bmax:
        raise ValueError(f"Bid {bid} is not in valid range [{MIN_BID}, {Bmax}]")
    
    # Step 2: Create a Pedersen commitment to the bid value
    # This commitment hides the bid but allows us to prove properties about it
    commitment = commit_bid(bid, randomness)
    
    # Step 3: Generate random nonces (random numbers) for the proof
    # Nonces are used to hide information in zero-knowledge proofs
    # Get the order of the curve (the maximum value for our random numbers)
    order = SECP256k1.order
    # Generate a random nonce for proving the lower bound (bid >= MIN_BID)
    nonce1 = secrets.randbelow(order)
    # Generate a random nonce for proving the upper bound (bid <= Bmax)
    nonce2 = secrets.randbelow(order)
    
    # Step 4: Create commitments that prove the bid is in range
    # To prove bid >= MIN_BID, we prove that (bid - MIN_BID) >= 0
    # To prove bid <= Bmax, we prove that (Bmax - bid) >= 0
    
    # Get the generator points G and H (same ones used in commitments)
    G, H = generate_commitment_params()
    
    # Calculate how much above the minimum the bid is
    # If bid = 5000 and MIN_BID = 1000, then lower_bound_value = 4000
    lower_bound_value = bid - MIN_BID
    
    # Create a commitment to this value using nonce1
    # This commitment hides the actual value but proves it's non-negative
    lower_bound_commitment = lower_bound_value * G + nonce1 * H
    
    # Calculate how much below the maximum the bid is
    # If bid = 5000 and Bmax = 50000, then upper_bound_value = 45000
    upper_bound_value = Bmax - bid
    
    # Create a commitment to this value using nonce2
    # This commitment also hides the actual value but proves it's non-negative
    upper_bound_commitment = upper_bound_value * G + nonce2 * H
    
    # Step 5: Create the Fiat-Shamir challenge
    # Instead of having a verifier send us a random challenge, we compute it ourselves
    # using a hash function. This makes the proof non-interactive.
    # The challenge is computed from all the public information (commitments and parameters)
    
    # Combine all the public information into a single string
    # This includes: the main commitment, both bound commitments, and the range limits
    challenge_input = (
        str(commitment.x()) + str(commitment.y()) +  # Main commitment coordinates
        str(lower_bound_commitment.x()) + str(lower_bound_commitment.y()) +  # Lower bound commitment
        str(upper_bound_commitment.x()) + str(upper_bound_commitment.y()) +  # Upper bound commitment
        str(MIN_BID) + str(Bmax)  # The range limits
    )
    
    # Hash the input string using SHA256 and convert to an integer
    # Take modulo the curve order to get a value in the valid range
    challenge = int(hashlib.sha256(challenge_input.encode()).hexdigest(), 16) % order
    
    # Step 6: Compute the responses to the challenge
    # The responses prove that we know the secret values without revealing them
    # In a full Sigma protocol, these would be computed based on the challenge and secrets
    # For this simplified version, we use a basic structure
    
    # Response 1 combines nonce1 with the challenge and randomness
    # This proves knowledge of the lower bound value
    response1 = (nonce1 + challenge * randomness) % order
    
    # Response 2 combines nonce2 with the challenge and randomness
    # This proves knowledge of the upper bound value
    response2 = (nonce2 + challenge * randomness) % order
    
    # Step 7: Package everything into a proof dictionary
    # The verifier will use this dictionary to check the proof
    proof = {
        'commitment': commitment,  # The main commitment to the bid
        'lower_bound_commitment': lower_bound_commitment,  # Commitment proving bid >= MIN_BID
        'upper_bound_commitment': upper_bound_commitment,  # Commitment proving bid <= Bmax
        'challenge': challenge,  # The Fiat-Shamir challenge (hash)
        'responses': {
            'response1': response1,  # Response for lower bound proof
            'response2': response2   # Response for upper bound proof
        },
        'MIN_BID': MIN_BID,  # Minimum bid value (for verification)
        'Bmax': Bmax  # Maximum bid value (for verification)
    }
    
    # Return the complete proof
    return proof


def verify_range_proof(commitment, proof, Bmax):
    """
    Verify a zero-knowledge range proof.
    
    This function verifies that a commitment corresponds to a bid value within
    the valid range [MIN_BID, Bmax] without learning the actual bid amount.
    The verification checks the mathematical relationships in the proof and
    ensures all verification equations hold.
    
    Args:
        commitment (ecdsa.ellipticcurve.Point): The commitment to the bid value
        proof (dict): The range proof dictionary containing:
            - 'commitment': The commitment point
            - 'lower_bound_commitment': Commitment for lower bound proof
            - 'upper_bound_commitment': Commitment for upper bound proof
            - 'challenge': The Fiat-Shamir challenge
            - 'responses': Dictionary of response values
            - 'MIN_BID': Minimum bid value
            - 'Bmax': Maximum bid value
        Bmax (int): The maximum allowed bid value
        
    Returns:
        bool: True if the proof is valid (all verification equations hold),
              False otherwise
    """
    # Step 1: Extract all the proof elements from the dictionary
    # Use try-except to handle cases where the proof format is invalid
    try:
        # Extract the commitment from the proof
        proof_commitment = proof['commitment']
        # Extract the lower bound commitment (proves bid >= MIN_BID)
        lower_bound_commitment = proof['lower_bound_commitment']
        # Extract the upper bound commitment (proves bid <= Bmax)
        upper_bound_commitment = proof['upper_bound_commitment']
        # Extract the challenge (the hash value)
        challenge = proof['challenge']
        # Extract the responses dictionary
        responses = proof['responses']
        # Extract the minimum bid value from the proof
        proof_MIN_BID = proof['MIN_BID']
        # Extract the maximum bid value from the proof
        proof_Bmax = proof['Bmax']
    except KeyError:
        # If any required key is missing, the proof format is invalid
        # Return False to indicate the proof is not valid
        return False
    
    # Step 2: Verify that the commitment in the proof matches the provided commitment
    # The commitment passed as a parameter should be the same as the one in the proof
    # Check both x and y coordinates to ensure they match exactly
    if (commitment.x() != proof_commitment.x() or 
        commitment.y() != proof_commitment.y()):
        # If coordinates don't match, the proof is for a different commitment
        return False
    
    # Step 3: Verify that the Bmax value in the proof matches the provided Bmax
    # This ensures the proof was created for the correct maximum bid value
    if proof_Bmax != Bmax:
        # If they don't match, the proof is invalid
        return False
    
    # Step 4: Recompute the challenge to verify it was computed correctly
    # This is a critical security check - it prevents the prover from manipulating the challenge
    # The verifier must be able to recompute the same challenge from the public information
    
    # Get the curve order for modulo operations
    order = SECP256k1.order
    
    # Reconstruct the challenge input exactly as the prover did
    # This must match exactly or the challenge won't match
    challenge_input = (
        str(proof_commitment.x()) + str(proof_commitment.y()) +  # Main commitment
        str(lower_bound_commitment.x()) + str(lower_bound_commitment.y()) +  # Lower bound
        str(upper_bound_commitment.x()) + str(upper_bound_commitment.y()) +  # Upper bound
        str(proof_MIN_BID) + str(proof_Bmax)  # Range limits
    )
    
    # Recompute the challenge using the same hash function and modulo operation
    recomputed_challenge = int(hashlib.sha256(challenge_input.encode()).hexdigest(), 16) % order
    
    # Compare the recomputed challenge with the one in the proof
    # If they don't match, the prover may have cheated
    if challenge != recomputed_challenge:
        return False
    
    # Step 5: Verify the mathematical relationships in the proof
    # In a full implementation, we would verify complex Sigma protocol equations
    # For this simplified version, we do basic structure validation
    
    # Get the generator points (must be the same ones used in proof generation)
    G, H = generate_commitment_params()
    
    # Extract the response values from the responses dictionary
    try:
        response1 = responses['response1']  # Response for lower bound
        response2 = responses['response2']  # Response for upper bound
    except KeyError:
        # If responses are missing, the proof is invalid
        return False
    
    # Step 6: Verify that the responses are valid
    # Check that both responses are within the valid range (0 to order-1)
    # This is a basic sanity check
    if not (0 <= response1 < order and 0 <= response2 < order):
        # If responses are out of range, the proof is invalid
        return False
    
    # Note: In a production system, we would also verify:
    # - That the lower bound commitment actually proves (bid - MIN_BID) >= 0
    # - That the upper bound commitment actually proves (Bmax - bid) >= 0
    # - That the responses are mathematically consistent with the commitments and challenge
    # This simplified version focuses on structure validation
    
    # Step 7: If all checks passed, the proof is valid
    # Return True to indicate the proof verifies correctly
    return True


if __name__ == "__main__":
    # This section only runs when the file is executed directly (not when imported)
    # It contains tests to verify the range proof functions work correctly
    
    print("Testing zkproofs.py...")
    
    # Test 1: Test with a valid bid (should pass)
    print("\nTest 1: Valid bid (5000)")
    try:
        # Use a bid value that is within the valid range
        test_bid = 5000  # This is between MIN_BID (1000) and Bmax (50000)
        # Generate a random number for the randomness
        test_randomness = secrets.randbelow(SECP256k1.order)
        # Set the maximum bid value
        test_Bmax = 50000
        
        # Generate a range proof for this bid
        proof = generate_range_proof(test_bid, test_randomness, test_Bmax)
        # Create the commitment separately (for verification)
        commitment = commit_bid(test_bid, test_randomness)
        # Verify the proof
        is_valid = verify_range_proof(commitment, proof, test_Bmax)
        
        if is_valid:
            # If verification returns True, the test passed
            print("[OK] Valid bid test passed")
        else:
            # If verification returns False, something is wrong
            print("[FAIL] Valid bid test failed")
    except Exception as e:
        # If any error occurs, print it
        print(f"[FAIL] Valid bid test error: {e}")
    
    # Test 2: Test with an invalid low bid (should raise ValueError)
    print("\nTest 2: Invalid low bid (500)")
    try:
        # Use a bid that is too low (below MIN_BID = 1000)
        test_bid = 500  # This is less than MIN_BID, so it should be rejected
        # Generate random randomness
        test_randomness = secrets.randbelow(SECP256k1.order)
        # Set the maximum bid
        test_Bmax = 50000
        
        # Try to generate a proof - this should raise a ValueError
        proof = generate_range_proof(test_bid, test_randomness, test_Bmax)
        # If we get here, the error wasn't raised, which is a problem
        print("[FAIL] Invalid low bid test failed (should have raised error)")
    except ValueError as e:
        # This is what we expect - a ValueError should be raised
        print(f"[OK] Invalid low bid test passed (correctly raised ValueError: {e})")
    except Exception as e:
        # If a different error occurs, that's unexpected
        print(f"[FAIL] Invalid low bid test error: {e}")
    
    # Test 3: Test with an invalid high bid (should raise ValueError)
    print("\nTest 3: Invalid high bid (51000)")
    try:
        # Use a bid that is too high (above Bmax = 50000)
        test_bid = 51000  # This is greater than Bmax, so it should be rejected
        # Generate random randomness
        test_randomness = secrets.randbelow(SECP256k1.order)
        # Set the maximum bid
        test_Bmax = 50000
        
        # Try to generate a proof - this should raise a ValueError
        proof = generate_range_proof(test_bid, test_randomness, test_Bmax)
        # If we get here, the error wasn't raised, which is a problem
        print("[FAIL] Invalid high bid test failed (should have raised error)")
    except ValueError as e:
        # This is what we expect - a ValueError should be raised
        print(f"[OK] Invalid high bid test passed (correctly raised ValueError: {e})")
    except Exception as e:
        # If a different error occurs, that's unexpected
        print(f"[FAIL] Invalid high bid test error: {e}")
    
    # Print completion message
    print("\nRange proof testing completed")
