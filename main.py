import hashlib
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87


def ethereum_address(pk: bytes) -> str:
    """Keccak256(pubkey)의 마지막 20 bytes → 0x... (42자)"""
    k = keccak.new(digest_bits=256)
    k.update(pk)
    return "0x" + k.hexdigest()[-40:]


def cosmos_address(pk: bytes, prefix: str = "cosmos") -> str:
    """SHA256(pubkey) → RIPEMD160 → bech32 인코딩"""
    sha = hashlib.sha256(pk).digest()
    ripe = hashlib.new("ripemd160", sha).digest()
    return bech32_encode(prefix, bech32_convert(ripe, 8, 5))


# bech32 인코딩 (RFC 표준)
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def bech32_polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk

def bech32_encode(hrp: str, data: list) -> str:
    combined = data + [0, 0, 0, 0, 0, 0]
    polymod = bech32_polymod([ord(c) >> 5 for c in hrp] + [0] +
                              [ord(c) & 31 for c in hrp] + combined) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)

def bech32_convert(data: bytes, from_bits: int, to_bits: int) -> list:
    acc, bits, result = 0, 0, []
    max_v = (1 << to_bits) - 1
    for b in data:
        acc = ((acc << from_bits) | b) & 0xFFFFFFFF
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & max_v)
    return result

def parse_public_key(pk: bytes) -> dict:
    return {
        "rho (A 시드)":    pk[:32],
        "t1  (A·s1+s2)":  pk[32:],
    }

def parse_secret_key(sk: bytes) -> dict:
    return {
        "rho (A 시드)":    sk[:32],
        "K   (서명 시드)": sk[32:64],
        "tr  (pk 해시)":   sk[64:128],
        "s1  (비밀 벡터)": sk[128:512],
        "s2  (비밀 벡터)": sk[512:896],
        "t0  (t 하위비트)":sk[896:],
    }

def demo(name, scheme):
    print(f"\n{'='*60}")
    print(f"  {name}")
    print(f"{'='*60}")

    # 키 생성
    pk, sk = scheme.keygen()
    print(f"\n[키 크기]")
    print(f"  공개키: {len(pk):>5} bytes")
    print(f"  비밀키: {len(sk):>5} bytes")

    # 공개키 구조
    print(f"\n[공개키 구조]")
    for label, value in parse_public_key(pk).items():
        print(f"  {label}: {len(value):>5} bytes  {value.hex()[:32]}...")

    # 비밀키 구조 (ML_DSA_44만)
    if name == "ML-DSA-44 (Dilithium2)":
        print(f"\n[비밀키 구조]")
        for label, value in parse_secret_key(sk).items():
            print(f"  {label}: {len(value):>5} bytes  {value.hex()[:32]}...")

    # 지갑 주소
    eth_addr = ethereum_address(pk)
    cos_addr = cosmos_address(pk)
    print(f"\n[지갑 주소]")
    print(f"  Ethereum (Keccak256[-20B]): {eth_addr}")
    print(f"  Cosmos   (SHA256→RIPE160):  {cos_addr}")

    # 서명 & 검증
    msg = b"Hello, post-quantum world!"
    sig = scheme.sign(sk, msg)
    valid = scheme.verify(pk, msg, sig)

    print(f"\n[서명]")
    print(f"  서명 크기: {len(sig)} bytes")
    print(f"  서명 (앞 32B): {sig.hex()[:64]}...")
    print(f"  검증 결과: {'OK' if valid else 'FAIL'}")

    # 위조 검증
    tampered = bytearray(sig)
    tampered[0] ^= 0xFF
    invalid = scheme.verify(pk, msg, bytes(tampered))
    print(f"  위조 서명 검증: {'OK (버그!)' if invalid else 'FAIL (정상)'}")


if __name__ == "__main__":
    print("\nCRYSTALS-Dilithium / ML-DSA 데모")
    print("NIST FIPS 204 표준 (2024)")

    demo("ML-DSA-44 (Dilithium2)", ML_DSA_44)  # NIST Level 2, ~128bit
    demo("ML-DSA-65 (Dilithium3)", ML_DSA_65)  # NIST Level 3, ~192bit
    demo("ML-DSA-87 (Dilithium5)", ML_DSA_87)  # NIST Level 5, ~256bit

    print(f"\n{'='*60}")
    print("  ECDSA 대비 요약")
    print(f"{'='*60}")
    print(f"  {'':20} {'ECDSA':>10} {'ML-DSA-44':>10} {'ML-DSA-65':>10} {'ML-DSA-87':>10}")
    print(f"  {'공개키':20} {'33B':>10} {'1312B':>10} {'1952B':>10} {'2592B':>10}")
    print(f"  {'비밀키':20} {'32B':>10} {'2528B':>10} {'4000B':>10} {'4864B':>10}")
    print(f"  {'서명':20} {'64B':>10} {'2420B':>10} {'3309B':>10} {'4627B':>10}")
    print(f"  {'보안 레벨':20} {'128bit':>10} {'128bit':>10} {'192bit':>10} {'256bit':>10}")
    print(f"  {'양자 안전':20} {'X':>10} {'O':>10} {'O':>10} {'O':>10}")
