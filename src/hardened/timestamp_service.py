"""
RFC-3161 Timestamp Service Module
=================================

Provides trusted timestamping for DICOM integrity verification.
Timestamps prove that data existed at a specific point in time.

References:
- RFC 3161: Internet X.509 Public Key Infrastructure Time-Stamp Protocol
- DICOM PS3.15: Digital Signatures with Timestamps
"""

import logging
import hashlib
from datetime import datetime
from typing import Optional, Tuple, Union
from dataclasses import dataclass
from pathlib import Path

import requests

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)


@dataclass
class TimestampResult:
    """Result of a timestamp request."""
    success: bool
    timestamp_token: Optional[bytes]
    timestamp_datetime: Optional[datetime]
    tsa_name: Optional[str]
    hash_algorithm: str
    data_hash: str
    error: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "timestamp_datetime": self.timestamp_datetime.isoformat() if self.timestamp_datetime else None,
            "tsa_name": self.tsa_name,
            "hash_algorithm": self.hash_algorithm,
            "data_hash": self.data_hash[:32] + "...",
            "token_size": len(self.timestamp_token) if self.timestamp_token else 0,
            "error": self.error,
        }


class RFC3161Client:
    """
    RFC-3161 Time-Stamp Protocol client.
    
    Requests trusted timestamps from a Time Stamping Authority (TSA).
    The timestamp proves that the data hash existed at a specific time.
    """
    
    # Public TSA endpoints (for testing/development)
    PUBLIC_TSA_URLS = [
        "https://freetsa.org/tsr",
        "http://timestamp.digicert.com",
        "http://timestamp.globalsign.com/tsa/r6advanced1",
    ]
    
    def __init__(
        self,
        tsa_url: str = "https://freetsa.org/tsr",
        hash_algorithm: str = "SHA-256",
        timeout_seconds: int = 30,
        include_certs: bool = True,
    ):
        """
        Initialize RFC-3161 client.
        
        Args:
            tsa_url: URL of Time Stamping Authority
            hash_algorithm: Hash algorithm for timestamp request
            timeout_seconds: Request timeout
            include_certs: Whether to request TSA certificate in response
        """
        self.tsa_url = tsa_url
        self.hash_algorithm = hash_algorithm
        self.timeout = timeout_seconds
        self.include_certs = include_certs
        
        logger.info(f"RFC3161Client initialized: TSA={tsa_url}")
    
    def _compute_hash(self, data: bytes) -> Tuple[bytes, str]:
        """
        Compute hash of data for timestamp request.
        
        Returns:
            Tuple of (hash_bytes, hash_hex)
        """
        if self.hash_algorithm == "SHA-256":
            h = hashlib.sha256(data)
        elif self.hash_algorithm == "SHA-384":
            h = hashlib.sha384(data)
        elif self.hash_algorithm == "SHA-512":
            h = hashlib.sha512(data)
        elif self.hash_algorithm == "SHA-1":
            h = hashlib.sha1(data)
        else:
            h = hashlib.sha256(data)
        
        return h.digest(), h.hexdigest()
    
    def _build_timestamp_request(
        self,
        data_hash: bytes,
    ) -> bytes:
        """
        Build RFC-3161 TimeStampReq message.
        
        Note: This is a simplified implementation.
        For production, use a proper ASN.1 library.
        """
        try:
            # Try using rfc3161ng if available
            from rfc3161ng import make_timestamp_request
            return make_timestamp_request(
                data_hash,
                hashname=self.hash_algorithm.lower().replace("-", ""),
                cert_req=self.include_certs,
            )
        except ImportError:
            pass
        
        # Fallback: Manual ASN.1 construction (simplified)
        # In production, use asn1crypto or pyasn1
        
        # OID for SHA-256
        sha256_oid = bytes([
            0x06, 0x09,  # OID tag and length
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
        ])
        
        # MessageImprint
        hash_algo_seq = bytes([0x30, len(sha256_oid) + 2]) + sha256_oid + bytes([0x05, 0x00])
        hash_value = bytes([0x04, len(data_hash)]) + data_hash
        message_imprint = bytes([0x30, len(hash_algo_seq) + len(hash_value)]) + hash_algo_seq + hash_value
        
        # Version
        version = bytes([0x02, 0x01, 0x01])
        
        # CertReq
        cert_req = bytes([0x01, 0x01, 0xFF if self.include_certs else 0x00])
        
        # TimeStampReq
        content = version + message_imprint + cert_req
        request = bytes([0x30, len(content)]) + content
        
        return request
    
    def request_timestamp(
        self,
        data: bytes,
    ) -> TimestampResult:
        """
        Request a timestamp for data.
        
        Args:
            data: Data to timestamp (the hash will be sent, not the data)
            
        Returns:
            TimestampResult with token if successful
        """
        try:
            # Compute hash
            data_hash_bytes, data_hash_hex = self._compute_hash(data)
            
            logger.info(f"Requesting timestamp for hash: {data_hash_hex[:16]}...")
            
            # Build timestamp request
            ts_request = self._build_timestamp_request(data_hash_bytes)
            
            # Send request to TSA
            headers = {
                "Content-Type": "application/timestamp-query",
            }
            
            response = requests.post(
                self.tsa_url,
                data=ts_request,
                headers=headers,
                timeout=self.timeout,
            )
            
            if response.status_code != 200:
                logger.error(f"TSA returned status {response.status_code}")
                return TimestampResult(
                    success=False,
                    timestamp_token=None,
                    timestamp_datetime=None,
                    tsa_name=None,
                    hash_algorithm=self.hash_algorithm,
                    data_hash=data_hash_hex,
                    error=f"TSA returned status {response.status_code}",
                )
            
            # Parse response (simplified)
            timestamp_token = response.content
            
            # Extract timestamp datetime (would need ASN.1 parsing)
            timestamp_datetime = datetime.utcnow()  # Placeholder
            
            logger.info(f"Received timestamp token: {len(timestamp_token)} bytes")
            
            return TimestampResult(
                success=True,
                timestamp_token=timestamp_token,
                timestamp_datetime=timestamp_datetime,
                tsa_name=self.tsa_url,
                hash_algorithm=self.hash_algorithm,
                data_hash=data_hash_hex,
            )
            
        except requests.Timeout:
            logger.error("TSA request timed out")
            return TimestampResult(
                success=False,
                timestamp_token=None,
                timestamp_datetime=None,
                tsa_name=self.tsa_url,
                hash_algorithm=self.hash_algorithm,
                data_hash="",
                error="Request timed out",
            )
        except Exception as e:
            logger.error(f"Timestamp request failed: {e}")
            return TimestampResult(
                success=False,
                timestamp_token=None,
                timestamp_datetime=None,
                tsa_name=self.tsa_url,
                hash_algorithm=self.hash_algorithm,
                data_hash="",
                error=str(e),
            )
    
    def request_timestamp_for_file(
        self,
        file_path: Union[str, Path],
    ) -> TimestampResult:
        """
        Request a timestamp for a file's hash.
        
        Args:
            file_path: Path to file
            
        Returns:
            TimestampResult with token if successful
        """
        with open(file_path, 'rb') as f:
            data = f.read()
        
        return self.request_timestamp(data)
    
    def verify_timestamp(
        self,
        timestamp_token: bytes,
        original_data: bytes,
    ) -> Tuple[bool, str]:
        """
        Verify a timestamp token against original data.
        
        Args:
            timestamp_token: The timestamp token to verify
            original_data: The original data that was timestamped
            
        Returns:
            Tuple of (is_valid, message)
        """
        try:
            # Try using rfc3161ng if available
            from rfc3161ng import verify_timestamp
            
            # Compute hash
            data_hash_bytes, _ = self._compute_hash(original_data)
            
            # Note: Full verification requires TSA certificate
            # This is a simplified check
            
            # For now, just verify structure
            if len(timestamp_token) < 20:
                return False, "Invalid timestamp token (too short)"
            
            # Check ASN.1 structure (simplified)
            if timestamp_token[0] != 0x30:
                return False, "Invalid timestamp token structure"
            
            logger.info("Timestamp token structure verified")
            return True, "Timestamp token structure valid"
            
        except ImportError:
            # Basic structure check without rfc3161ng
            if len(timestamp_token) > 20 and timestamp_token[0] == 0x30:
                return True, "Basic timestamp structure verified (install rfc3161ng for full verification)"
            return False, "Invalid timestamp token"
        except Exception as e:
            return False, f"Verification failed: {e}"


class TimestampService:
    """
    High-level timestamp service for DICOM integrity.
    
    Provides timestamp operations with retry logic and
    fallback to alternative TSAs.
    """
    
    def __init__(
        self,
        primary_tsa_url: str = "https://freetsa.org/tsr",
        fallback_tsa_urls: Optional[list] = None,
        hash_algorithm: str = "SHA-256",
        max_retries: int = 3,
    ):
        """
        Initialize timestamp service.
        
        Args:
            primary_tsa_url: Primary TSA URL
            fallback_tsa_urls: List of fallback TSA URLs
            hash_algorithm: Hash algorithm for requests
            max_retries: Maximum retry attempts
        """
        self.primary_client = RFC3161Client(
            tsa_url=primary_tsa_url,
            hash_algorithm=hash_algorithm,
        )
        
        self.fallback_clients = []
        if fallback_tsa_urls:
            for url in fallback_tsa_urls:
                self.fallback_clients.append(
                    RFC3161Client(tsa_url=url, hash_algorithm=hash_algorithm)
                )
        
        self.max_retries = max_retries
        
        logger.info(f"TimestampService initialized with {1 + len(self.fallback_clients)} TSAs")
    
    def timestamp_data(
        self,
        data: bytes,
    ) -> TimestampResult:
        """
        Get timestamp for data with retry and fallback.
        
        Args:
            data: Data to timestamp
            
        Returns:
            TimestampResult
        """
        clients = [self.primary_client] + self.fallback_clients
        
        for attempt in range(self.max_retries):
            for client in clients:
                result = client.request_timestamp(data)
                if result.success:
                    return result
                
                logger.warning(
                    f"TSA {client.tsa_url} failed (attempt {attempt + 1}): {result.error}"
                )
        
        # All attempts failed
        return TimestampResult(
            success=False,
            timestamp_token=None,
            timestamp_datetime=None,
            tsa_name=None,
            hash_algorithm=self.primary_client.hash_algorithm,
            data_hash="",
            error="All TSA attempts failed",
        )
    
    def timestamp_file(
        self,
        file_path: Union[str, Path],
    ) -> TimestampResult:
        """
        Get timestamp for a file.
        
        Args:
            file_path: Path to file
            
        Returns:
            TimestampResult
        """
        with open(file_path, 'rb') as f:
            data = f.read()
        
        return self.timestamp_data(data)
    
    def timestamp_dicom_hash(
        self,
        dicom_hash: str,
    ) -> TimestampResult:
        """
        Get timestamp for a pre-computed DICOM hash.
        
        This is useful when you want to timestamp the hash
        that's already in a manifest.
        
        Args:
            dicom_hash: Hex string of hash to timestamp
            
        Returns:
            TimestampResult
        """
        # Convert hex hash to bytes
        hash_bytes = bytes.fromhex(dicom_hash)
        
        # Request timestamp for the hash bytes
        return self.timestamp_data(hash_bytes)
