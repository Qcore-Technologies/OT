"""JA3 and JA4 TLS fingerprinting utilities."""

import hashlib
from typing import List, Optional


def compute_ja3(
    tls_version: int,
    ciphers: List[int],
    extensions: List[int],
    supported_groups: List[int],
    ec_point_formats: List[int]
) -> str:
    """
    Compute JA3 fingerprint from TLS ClientHello parameters.

    JA3 format: MD5(TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)

    Args:
        tls_version: TLS version number
        ciphers: List of cipher suite IDs
        extensions: List of extension IDs
        supported_groups: List of supported group IDs (elliptic curves)
        ec_point_formats: List of EC point format IDs

    Returns:
        32-character MD5 hex digest
    """
    # Convert lists to comma-separated strings
    ciphers_str = ",".join(str(c) for c in ciphers)
    extensions_str = ",".join(str(e) for e in extensions)
    groups_str = ",".join(str(g) for g in supported_groups)
    formats_str = ",".join(str(f) for f in ec_point_formats)

    # Build JA3 string
    ja3_string = f"{tls_version},{ciphers_str},{extensions_str},{groups_str},{formats_str}"

    # Compute MD5 hash
    return hashlib.md5(ja3_string.encode()).hexdigest()


def compute_ja4(
    tls_version: int,
    ciphers: List[int],
    extensions: List[int],
    supported_groups: List[int],
    signature_algorithms: List[int],
    is_quic: bool = False
) -> str:
    """
    Compute JA4 fingerprint from TLS ClientHello parameters.

    JA4 is an improved version of JA3 with better format.
    Format: [protocol][version][ciphers_count]_[cipher_hash]_[extension_hash]

    Args:
        tls_version: TLS version number
        ciphers: List of cipher suite IDs
        extensions: List of extension IDs (sorted)
        supported_groups: List of supported group IDs
        signature_algorithms: List of signature algorithm IDs
        is_quic: Whether this is QUIC protocol

    Returns:
        JA4 fingerprint string
    """
    # Protocol: 't' for TCP, 'q' for QUIC
    protocol = 'q' if is_quic else 't'

    # Version: map TLS version to simple format
    version_map = {
        0x0301: '10',  # TLS 1.0
        0x0302: '11',  # TLS 1.1
        0x0303: '12',  # TLS 1.2
        0x0304: '13',  # TLS 1.3
    }
    version = version_map.get(tls_version, '00')

    # Cipher count (2 digits)
    cipher_count = f"{len(ciphers):02d}"

    # Hash ciphers (first 12 chars of SHA256)
    cipher_str = ",".join(str(c) for c in sorted(ciphers))
    cipher_hash = hashlib.sha256(cipher_str.encode()).hexdigest()[:12]

    # Hash extensions + groups + signature algorithms
    # Sort and concatenate
    all_extensions = sorted(extensions + supported_groups + signature_algorithms)
    ext_str = ",".join(str(e) for e in all_extensions)
    ext_hash = hashlib.sha256(ext_str.encode()).hexdigest()[:12]

    return f"{protocol}{version}{cipher_count}_{cipher_hash}_{ext_hash}"


def ja3_to_dict(
    tls_version: int,
    ciphers: List[int],
    extensions: List[int],
    supported_groups: List[int],
    ec_point_formats: List[int]
) -> dict:
    """
    Compute JA3 and return both the hash and the original string.

    Returns:
        Dictionary with 'hash' and 'string' keys
    """
    # Build JA3 string
    ciphers_str = ",".join(str(c) for c in ciphers)
    extensions_str = ",".join(str(e) for e in extensions)
    groups_str = ",".join(str(g) for g in supported_groups)
    formats_str = ",".join(str(f) for f in ec_point_formats)

    ja3_string = f"{tls_version},{ciphers_str},{extensions_str},{groups_str},{formats_str}"
    ja3_hash = hashlib.md5(ja3_string.encode()).hexdigest()

    return {
        "hash": ja3_hash,
        "string": ja3_string
    }
