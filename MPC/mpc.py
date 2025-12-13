try:
    # Try relative import first (when run as module)
    from .secretsharing import P, reconstruct, share_value
except ImportError:
    # Fall back to absolute import (when run directly or from parent)
    import sys
    import os
    # Add parent directory to path
    parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if parent_dir not in sys.path:
        sys.path.insert(0, parent_dir)
    from MPC.secretsharing import P, reconstruct, share_value


def mpc_add(a_shares, b_shares, p: int = P):
    """
    Add two shared values component-wise modulo p.
    """
    return tuple((ai + bi) % p for ai, bi in zip(a_shares, b_shares))


def mpc_sub(a_shares, b_shares, p: int = P):
    """
    Subtract b from a in shared form: a - b.
    """
    return tuple((ai - bi) % p for ai, bi in zip(a_shares, b_shares))


def mpc_mult(a_shares, b_shares, p: int = P):
    """
    Simple NON-secure multiplication:
    - reconstruct a and b
    - multiply in the clear
    - reshare the result
    (Used here ONLY for completeness of educational project)
    """
    a = reconstruct(a_shares, p)
    b = reconstruct(b_shares, p)
    prod = (a * b) % p
    return share_value(prod, p)


def mpc_compare(a_shares, b_shares, p: int = P) -> int:
    """
    Compare two secret-shared values using delta protocol.

    Returns:
        1  --> a >= b
       -1  --> a < b
    """

    # Compute delta shares: δ_i = a_i - b_i mod p
    delta_shares = tuple((ai - bi) % p for ai, bi in zip(a_shares, b_shares))

    # Reconstruct δ = a - b  (mod p)
    delta = reconstruct(delta_shares, p)

    # Interpret δ as signed integer
    # If δ > p/2, then δ is actually negative in modular arithmetic
    if delta > p // 2:
        delta_signed = delta - p
    else:
        delta_signed = delta

    # Decide based on sign; tie => a >= b (keeps first max bidder)
    if delta_signed > 0:
        return 1   # a > b
    else:
        return -1  # a <= b  (keep earlier bidder in a tie)



def mpc_argmax(bidders_shares, p: int = P):
    """
    Given a list of (bidder_id, shares),
    return (winning_bidder_id, winning_bid).
    """
    if not bidders_shares:
        raise ValueError("No bidders provided.")

    # Start with first bidder as current winner
    current_winner_id, current_winner_shares = bidders_shares[0]

    # Compare with each remaining bidder
    for bidder_id, shares in bidders_shares[1:]:
        cmp_result = mpc_compare(shares, current_winner_shares, p)
        if cmp_result == 1:  # candidate >= current winner
            current_winner_id, current_winner_shares = bidder_id, shares

    # Reveal ONLY the winning bid (not others!)
    winning_bid = reconstruct(current_winner_shares, p)
    return current_winner_id, winning_bid


# Testing code

if __name__ == "__main__":
    # test values from project description

    bidders = [
        ("A", share_value(150)),
        ("B", share_value(920)),
        ("C", share_value(600)),
    ]
    print("(150, 920, 600) →", mpc_argmax(bidders))

    bidders = [
        ("A", share_value(350)),
        ("B", share_value(350)),
        ("C", share_value(100)),
        ("D", share_value(300)),
    ]
    print("(350,350,100,300) →", mpc_argmax(bidders))

    bidders = [
        ("A", share_value(10)),
        ("B", share_value(999)),
        ("C", share_value(300)),
        ("D", share_value(700)),
        ("E", share_value(2000)),
    ]
    print("(10,999,300,700,2000) →", mpc_argmax(bidders))
