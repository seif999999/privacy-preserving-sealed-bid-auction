import secrets

# Large prime modulus (must be > max bid range)
P = 2_147_483_647  


def share_value(x: int, p: int = P):
    """
    Split a value x into 3 additive secret shares:
    x1 + x2 + x3 ≡ x (mod p)
    """
    x = x % p  # normalize input
    x1 = secrets.randbelow(p)
    x2 = secrets.randbelow(p)
    x3 = (x - x1 - x2) % p
    return (x1, x2, x3)


def reconstruct(shares, p: int = P) -> int:
    """
    Reconstruct the secret value from its list/tuple of shares.
    """
    total = 0
    for s in shares:
        total = (total + s) % p
    return total

# Testing code

if __name__ == "__main__":
    val = 500
    shares = share_value(val)
    print("Shares:", shares)
    print("Reconstructed:", reconstruct(shares))
