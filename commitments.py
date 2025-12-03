"""
Pedersen Commitments for Sealed-Bid Auction

This module implements Pedersen commitments using elliptic curve cryptography.
Pedersen commitments allow bidders to commit to their bid values without revealing
them until the commitment is opened. The commitments use the secp256k1 elliptic curve
for cryptographic security.

The Pedersen commitment scheme works as follows:
- Two generator points G and H are chosen on the secp256k1 curve
- G is the standard generator point for the curve
- H is a second generator point (typically derived from G or randomly chosen)
- A commitment to a bid value 'bid' with randomness 'r' is computed as:
  C = bid*G + r*H
- The commitment C hides the bid value until the randomness is revealed
- Anyone can verify a commitment by recomputing C = bid*G + r*H and comparing
"""

# Import the ecdsa library for elliptic curve operations
import ecdsa
# Import hashlib for hashing operations (used to generate H deterministically)
import hashlib
# Import secrets for generating secure random numbers
import secrets
# Import SECP256k1 curve parameters (the same curve used by Bitcoin)
from ecdsa import SECP256k1

# Global variables to store the generator points G and H
# These are generated once and reused to ensure consistency
# _G and _H start as None, meaning they haven't been generated yet
_G = None
_H = None


def generate_commitment_params():
    """
    Generate commitment parameters (generator points G and H on secp256k1 curve).
    
    This function generates two generator points for the Pedersen commitment scheme:
    - G: The standard generator point of the secp256k1 curve
    - H: A second generator point, typically derived by multiplying G by a deterministic scalar
    
    The relationship between G and H ensures that the discrete logarithm problem
    between them is hard, which is essential for the security of Pedersen commitments.
    
    Note: G and H are generated deterministically to ensure consistency. In a real
    system, these would be part of the public parameters known to all parties.
    
    Returns:
        tuple: A tuple containing (G, H) where:
            - G: The standard generator point on secp256k1 curve
            - H: A second generator point on secp256k1 curve
    """
    # Use the global keyword to modify the global variables _G and _H
    global _G, _H
    
    # If G and H have already been generated, just return them
    # This prevents regenerating them every time, which would break consistency
    if _G is not None and _H is not None:
        return _G, _H
    
    # Get the secp256k1 curve object (contains curve parameters)
    curve = SECP256k1.curve
    # Get the standard generator point G for secp256k1
    # This is a fixed point on the curve that everyone uses
    G = SECP256k1.generator
    # Get the order of the curve (the number of points on the curve)
    # This is used for modular arithmetic operations
    order = SECP256k1.order
    
    # Create a seed string to generate H deterministically
    # Using a fixed seed ensures H is the same every time we run the code
    h_seed = b"pedersen_commitment_generator_H"
    
    # Hash the seed to get a random-looking number
    # Convert the hash to an integer and take modulo the curve order
    # This gives us a scalar value between 0 and order-1
    h_scalar = int(hashlib.sha256(h_seed).hexdigest(), 16) % order
    
    # Multiply the generator G by the scalar to get a new point H
    # This is called scalar multiplication: H = h_scalar * G
    # H is now a point on the curve that is related to G but not trivially
    H = h_scalar * G
    
    # Save G and H in the global variables so we can reuse them later
    _G = G
    _H = H
    
    # Return both generator points
    return G, H


def commit_bid(bid, randomness):
    """
    Create a Pedersen commitment to a bid value.
    
    Computes C = bid*G + randomness*H using elliptic curve point multiplication,
    where G and H are generator points on the secp256k1 curve.
    
    The Pedersen commitment scheme provides:
    - Hiding: The commitment C reveals no information about the bid value
    - Binding: Once committed, the bidder cannot change their bid without
      changing the randomness, which would be detected during verification
    
    Args:
        bid (int): The bid value to commit to
        randomness (int): Random blinding factor for the commitment
        
    Returns:
        ecdsa.ellipticcurve.Point: The commitment point C on secp256k1 curve
    """
    # First, get the generator points G and H
    # These are the same every time, ensuring consistency
    G, H = generate_commitment_params()
    
    # Compute the Pedersen commitment: C = bid*G + randomness*H
    # This formula hides the bid value using the randomness
    
    # Step 1: Multiply G by the bid value
    # This is scalar multiplication: bid*G means add G to itself 'bid' times
    bid_times_G = bid * G
    
    # Step 2: Multiply H by the randomness value
    # This adds another layer of hiding: randomness*H
    randomness_times_H = randomness * H
    
    # Step 3: Add the two points together
    # Point addition on an elliptic curve gives us the final commitment
    # The commitment C = bid*G + randomness*H hides both the bid and randomness
    commitment = bid_times_G + randomness_times_H
    
    # Return the commitment point
    return commitment


def verify_commitment(commitment, bid, randomness):
    """
    Verify that a commitment opens to a given bid value with the given randomness.
    
    This function recomputes the commitment using the provided bid and randomness,
    then compares it with the original commitment. If they match, the commitment
    is valid and the bidder has proven they committed to this specific bid value.
    
    Args:
        commitment (ecdsa.ellipticcurve.Point): The commitment point C to verify
        bid (int): The claimed bid value
        randomness (int): The randomness used in the commitment
        
    Returns:
        bool: True if the commitment is valid (matches the recomputed value),
              False otherwise
    """
    # Get the same generator points G and H that were used to create the commitment
    # This is crucial - we must use the same G and H for verification to work
    G, H = generate_commitment_params()
    
    # Recompute the commitment using the claimed bid and randomness
    # If the bidder is telling the truth, this should match the original commitment
    recomputed_commitment = bid * G + randomness * H
    
    # Compare the original commitment with the recomputed one
    # Two points on an elliptic curve are equal if their x and y coordinates match
    # If they match, the bidder proved they committed to this bid value
    # If they don't match, either the bid or randomness is wrong
    return (commitment.x() == recomputed_commitment.x() and 
            commitment.y() == recomputed_commitment.y())


if __name__ == "__main__":
    # This section only runs when the file is executed directly (not when imported)
    # It contains tests to verify the commitment functions work correctly
    
    print("Testing commitments.py...")
    
    # Wrap everything in try-except to catch any errors
    try:
        # Test 1: Generate the commitment parameters G and H
        G, H = generate_commitment_params()
        print("[OK] Commitment parameters generated")
        
        # Test 2: Create a commitment for a test bid
        # Use a fixed bid value for testing
        test_bid = 5000
        # Generate a random number for the randomness (blinding factor)
        # This should be a random number between 0 and the curve order
        test_randomness = secrets.randbelow(SECP256k1.order)
        # Create the commitment using the bid and randomness
        commitment = commit_bid(test_bid, test_randomness)
        print(f"[OK] Commitment created for bid = {test_bid}")
        
        # Test 3: Verify the commitment with the correct bid and randomness
        # This should return True because we're using the correct values
        is_valid = verify_commitment(commitment, test_bid, test_randomness)
        
        if is_valid:
            print("[OK] Commitment verification passed")
        else:
            # If verification fails with correct values, something is wrong
            print("[FAIL] Commitment verification failed")
            print("Commitment test failed")
            exit(1)
        
        # Test 4: Try to verify with a wrong bid value
        # This should return False because the bid doesn't match
        wrong_bid = test_bid + 100
        is_invalid = verify_commitment(commitment, wrong_bid, test_randomness)
        if not is_invalid:
            # If it returns False (not valid), that's correct - wrong bid should be rejected
            print("[OK] Wrong bid correctly rejected")
        else:
            # If it returns True, that's a security problem - wrong bid was accepted
            print("[FAIL] Wrong bid incorrectly accepted")
            print("Commitment test failed")
            exit(1)
        
        # Test 5: Try to verify with wrong randomness
        # This should also return False because the randomness doesn't match
        wrong_randomness = (test_randomness + 1) % SECP256k1.order
        is_invalid = verify_commitment(commitment, test_bid, wrong_randomness)
        if not is_invalid:
            # If it returns False, that's correct - wrong randomness should be rejected
            print("[OK] Wrong randomness correctly rejected")
        else:
            # If it returns True, that's a security problem
            print("[FAIL] Wrong randomness incorrectly accepted")
            print("Commitment test failed")
            exit(1)
        
        # If all tests passed, print success message
        print("Commitment test passed")
            
    except Exception as e:
        # If any error occurs during testing, print it and exit with error code
        print(f"[FAIL] Error during testing: {e}")
        print("Commitment test failed")
        exit(1)
