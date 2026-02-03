"""
Hash Engine Module
==================

Provides cryptographic hash computation for DICOM files and pixel data.
Supports SHA-256, SHA-512, and SHA3-256 algorithms per NIST SHS.

References:
- NIST FIPS 180-4: Secure Hash Standard (SHS)
- NIST FIPS 202: SHA-3 Standard
"""

import hashlib
import logging
from enum import Enum
from pathlib import Path
from typing import Optional, Union, BinaryIO
from dataclasses import dataclass

logger = logging.getLogger(__name__)


class HashAlgorithm(Enum):
    """Supported cryptographic hash algorithms (NIST-approved)."""
    SHA256 = "SHA-256"
    SHA512 = "SHA-512"
    SHA3_256 = "SHA3-256"
    SHA3_512 = "SHA3-512"
    
    @property
    def hashlib_name(self) -> str:
        """Get the hashlib function name for this algorithm."""
        mapping = {
            HashAlgorithm.SHA256: "sha256",
            HashAlgorithm.SHA512: "sha512",
            HashAlgorithm.SHA3_256: "sha3_256",
            HashAlgorithm.SHA3_512: "sha3_512",
        }
        return mapping[self]


class HashScope(Enum):
    """Scope of data to hash."""
    FULL_FILE = "full-file"
    PIXEL_DATA_ONLY = "pixel-data-only"
    WHITELIST = "whitelist"


@dataclass
class HashResult:
    """Result of a hash computation."""
    digest_hex: str
    algorithm: HashAlgorithm
    scope: HashScope
    byte_count: int
    sop_instance_uid: Optional[str] = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary for manifest storage."""
        return {
            "digest_hex": self.digest_hex,
            "hash_algo": self.algorithm.value,
            "scope": self.scope.value,
            "byte_count": self.byte_count,
            "sop_instance_uid": self.sop_instance_uid,
        }


class HashEngine:
    """
    Cryptographic hash computation engine for DICOM integrity verification.
    
    Supports streaming hash computation for large files and various
    scoping options (full file, pixel data only, or whitelist of elements).
    """
    
    # Buffer size for streaming hash computation (1MB)
    BUFFER_SIZE = 1024 * 1024
    
    def __init__(
        self,
        algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        scope: HashScope = HashScope.FULL_FILE,
    ):
        """
        Initialize the hash engine.
        
        Args:
            algorithm: Hash algorithm to use (default: SHA-256)
            scope: Scope of data to hash (default: full file)
        """
        self.algorithm = algorithm
        self.scope = scope
        logger.info(f"HashEngine initialized with {algorithm.value}, scope: {scope.value}")
    
    def _create_hasher(self):
        """Create a new hash object for the configured algorithm."""
        return hashlib.new(self.algorithm.hashlib_name)
    
    def compute_file_hash(
        self,
        file_path: Union[str, Path],
        sop_instance_uid: Optional[str] = None,
    ) -> HashResult:
        """
        Compute hash of entire DICOM file (full-file scope).
        
        Args:
            file_path: Path to the DICOM file
            sop_instance_uid: Optional SOP Instance UID for reference
            
        Returns:
            HashResult with computed digest
        """
        file_path = Path(file_path)
        hasher = self._create_hasher()
        byte_count = 0
        
        logger.debug(f"Computing {self.algorithm.value} hash for file: {file_path}")
        
        with open(file_path, 'rb') as f:
            while chunk := f.read(self.BUFFER_SIZE):
                hasher.update(chunk)
                byte_count += len(chunk)
        
        digest = hasher.hexdigest()
        logger.info(f"Computed hash for {file_path.name}: {digest[:16]}...")
        
        return HashResult(
            digest_hex=digest,
            algorithm=self.algorithm,
            scope=HashScope.FULL_FILE,
            byte_count=byte_count,
            sop_instance_uid=sop_instance_uid,
        )
    
    def compute_bytes_hash(
        self,
        data: bytes,
        scope: Optional[HashScope] = None,
        sop_instance_uid: Optional[str] = None,
    ) -> HashResult:
        """
        Compute hash of raw bytes.
        
        Args:
            data: Bytes to hash
            scope: Scope descriptor (for metadata)
            sop_instance_uid: Optional SOP Instance UID for reference
            
        Returns:
            HashResult with computed digest
        """
        hasher = self._create_hasher()
        hasher.update(data)
        
        return HashResult(
            digest_hex=hasher.hexdigest(),
            algorithm=self.algorithm,
            scope=scope or self.scope,
            byte_count=len(data),
            sop_instance_uid=sop_instance_uid,
        )
    
    def compute_stream_hash(
        self,
        stream: BinaryIO,
        scope: Optional[HashScope] = None,
        sop_instance_uid: Optional[str] = None,
    ) -> HashResult:
        """
        Compute hash from a binary stream.
        
        Args:
            stream: Binary file-like object
            scope: Scope descriptor (for metadata)
            sop_instance_uid: Optional SOP Instance UID for reference
            
        Returns:
            HashResult with computed digest
        """
        hasher = self._create_hasher()
        byte_count = 0
        
        while chunk := stream.read(self.BUFFER_SIZE):
            hasher.update(chunk)
            byte_count += len(chunk)
        
        return HashResult(
            digest_hex=hasher.hexdigest(),
            algorithm=self.algorithm,
            scope=scope or self.scope,
            byte_count=byte_count,
            sop_instance_uid=sop_instance_uid,
        )
    
    def compute_pixel_data_hash(
        self,
        pixel_data: bytes,
        sop_instance_uid: Optional[str] = None,
    ) -> HashResult:
        """
        Compute hash of pixel data only.
        
        Use this when downstream systems may modify DICOM headers
        (e.g., de-identification, tag coercion) but pixel data
        must remain intact.
        
        Args:
            pixel_data: Raw pixel data bytes (7FE0,0010)
            sop_instance_uid: Optional SOP Instance UID for reference
            
        Returns:
            HashResult with computed digest
        """
        return self.compute_bytes_hash(
            data=pixel_data,
            scope=HashScope.PIXEL_DATA_ONLY,
            sop_instance_uid=sop_instance_uid,
        )
    
    def verify_hash(
        self,
        data: bytes,
        expected_digest: str,
    ) -> bool:
        """
        Verify that data matches expected hash.
        
        Args:
            data: Data to verify
            expected_digest: Expected hash digest (hex string)
            
        Returns:
            True if hash matches, False otherwise
        """
        computed = self.compute_bytes_hash(data)
        matches = computed.digest_hex.lower() == expected_digest.lower()
        
        if not matches:
            logger.warning(
                f"Hash mismatch: expected {expected_digest[:16]}..., "
                f"got {computed.digest_hex[:16]}..."
            )
        
        return matches
    
    def verify_file_hash(
        self,
        file_path: Union[str, Path],
        expected_digest: str,
    ) -> bool:
        """
        Verify that file matches expected hash.
        
        Args:
            file_path: Path to file to verify
            expected_digest: Expected hash digest (hex string)
            
        Returns:
            True if hash matches, False otherwise
        """
        computed = self.compute_file_hash(file_path)
        matches = computed.digest_hex.lower() == expected_digest.lower()
        
        if not matches:
            logger.warning(
                f"File hash mismatch for {file_path}: "
                f"expected {expected_digest[:16]}..., "
                f"got {computed.digest_hex[:16]}..."
            )
        
        return matches


class HMACEngine:
    """
    HMAC computation for manifest authentication.
    
    Provides message authentication to prevent manifest spoofing.
    Use when you need to prove who created the hash without full PKI.
    """
    
    def __init__(
        self,
        secret_key: bytes,
        algorithm: HashAlgorithm = HashAlgorithm.SHA256,
    ):
        """
        Initialize HMAC engine.
        
        Args:
            secret_key: Shared secret for HMAC computation
            algorithm: Hash algorithm to use
        """
        self.secret_key = secret_key
        self.algorithm = algorithm
    
    def compute_hmac(self, data: bytes) -> str:
        """
        Compute HMAC for data.
        
        Args:
            data: Data to authenticate
            
        Returns:
            HMAC digest as hex string
        """
        import hmac
        h = hmac.new(
            self.secret_key,
            data,
            self.algorithm.hashlib_name
        )
        return h.hexdigest()
    
    def verify_hmac(self, data: bytes, expected_hmac: str) -> bool:
        """
        Verify HMAC for data.
        
        Args:
            data: Data to verify
            expected_hmac: Expected HMAC digest
            
        Returns:
            True if HMAC matches
        """
        import hmac
        computed = self.compute_hmac(data)
        return hmac.compare_digest(computed.lower(), expected_hmac.lower())


# Convenience functions
def compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data).hexdigest()


def compute_sha512(data: bytes) -> str:
    """Compute SHA-512 hash of data."""
    return hashlib.sha512(data).hexdigest()


def compute_file_sha256(file_path: Union[str, Path]) -> str:
    """Compute SHA-256 hash of file."""
    engine = HashEngine(HashAlgorithm.SHA256)
    result = engine.compute_file_hash(file_path)
    return result.digest_hex
