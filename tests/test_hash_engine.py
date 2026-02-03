"""
Hash Engine Tests
=================

Unit tests for the hash computation engine.
"""

import pytest
import tempfile
import os
from pathlib import Path

from src.core.hash_engine import HashEngine, HashAlgorithm, HashResult, HashScope, HMACEngine


class TestHashEngine:
    """Tests for HashEngine class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.engine = HashEngine(algorithm=HashAlgorithm.SHA256)
    
    def test_compute_bytes_hash_sha256(self):
        """Test SHA-256 hash of bytes."""
        data = b"Hello, DICOM World!"
        result = self.engine.compute_bytes_hash(data)
        
        assert result is not None
        assert result.algorithm == HashAlgorithm.SHA256
        assert len(result.digest_hex) == 64  # SHA-256 produces 64 hex chars
        assert result.byte_count == len(data)
    
    def test_compute_bytes_hash_sha512(self):
        """Test SHA-512 hash of bytes."""
        engine = HashEngine(algorithm=HashAlgorithm.SHA512)
        data = b"Hello, DICOM World!"
        result = engine.compute_bytes_hash(data)
        
        assert result.algorithm == HashAlgorithm.SHA512
        assert len(result.digest_hex) == 128  # SHA-512 produces 128 hex chars
    
    def test_compute_bytes_hash_sha3_256(self):
        """Test SHA3-256 hash of bytes."""
        engine = HashEngine(algorithm=HashAlgorithm.SHA3_256)
        data = b"Hello, DICOM World!"
        result = engine.compute_bytes_hash(data)
        
        assert result.algorithm == HashAlgorithm.SHA3_256
        assert len(result.digest_hex) == 64
    
    def test_compute_file_hash(self):
        """Test hash computation from file."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".dcm") as f:
            test_data = b"Test DICOM file content " * 1000
            f.write(test_data)
            temp_path = f.name
        
        try:
            result = self.engine.compute_file_hash(temp_path)
            
            assert result is not None
            assert result.byte_count == len(test_data)
            assert len(result.digest_hex) == 64
            
            # Verify consistency
            result2 = self.engine.compute_file_hash(temp_path)
            assert result.digest_hex == result2.digest_hex
        finally:
            os.unlink(temp_path)
    
    def test_hash_consistency(self):
        """Test that same data produces same hash."""
        data = b"Consistent data for hashing"
        
        result1 = self.engine.compute_bytes_hash(data)
        result2 = self.engine.compute_bytes_hash(data)
        
        assert result1.digest_hex == result2.digest_hex
    
    def test_hash_uniqueness(self):
        """Test that different data produces different hashes."""
        data1 = b"First data set"
        data2 = b"Second data set"
        
        result1 = self.engine.compute_bytes_hash(data1)
        result2 = self.engine.compute_bytes_hash(data2)
        
        assert result1.digest_hex != result2.digest_hex
    
    def test_streaming_hash(self):
        """Test streaming hash computation."""
        from io import BytesIO
        
        data = b"chunk1chunk2chunk3"
        stream = BytesIO(data)
        
        result = self.engine.compute_stream_hash(stream)
        
        # Compare with non-streaming result
        expected = self.engine.compute_bytes_hash(data)
        
        assert result.digest_hex == expected.digest_hex
    
    def test_verify_hash_success(self):
        """Test hash verification with correct hash."""
        data = b"Data to verify"
        result = self.engine.compute_bytes_hash(data)
        
        assert self.engine.verify_hash(data, result.digest_hex)
    
    def test_verify_hash_failure(self):
        """Test hash verification with incorrect hash."""
        data = b"Original data"
        wrong_hash = "a" * 64
        
        assert not self.engine.verify_hash(data, wrong_hash)
    
    def test_empty_data(self):
        """Test hash of empty data."""
        result = self.engine.compute_bytes_hash(b"")
        
        assert result is not None
        assert result.byte_count == 0
        # SHA-256 of empty string is known value
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert result.digest_hex == expected


class TestHMACEngine:
    """Tests for HMACEngine class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.secret_key = b"super_secret_key_12345"
        self.engine = HMACEngine(
            secret_key=self.secret_key,
            algorithm=HashAlgorithm.SHA256,
        )
    
    def test_compute_hmac(self):
        """Test HMAC computation."""
        data = b"Message to authenticate"
        hmac_value = self.engine.compute_hmac(data)
        
        assert hmac_value is not None
        assert len(hmac_value) == 64  # SHA-256 HMAC
    
    def test_verify_hmac_success(self):
        """Test HMAC verification with correct value."""
        data = b"Message to verify"
        hmac_value = self.engine.compute_hmac(data)
        
        assert self.engine.verify_hmac(data, hmac_value)
    
    def test_verify_hmac_failure(self):
        """Test HMAC verification with incorrect value."""
        data = b"Original message"
        wrong_hmac = "b" * 64
        
        assert not self.engine.verify_hmac(data, wrong_hmac)
    
    def test_different_keys_produce_different_hmacs(self):
        """Test that different keys produce different HMACs."""
        data = b"Same message"
        
        engine2 = HMACEngine(
            secret_key=b"different_secret_key",
            algorithm=HashAlgorithm.SHA256,
        )
        
        hmac1 = self.engine.compute_hmac(data)
        hmac2 = engine2.compute_hmac(data)
        
        assert hmac1 != hmac2
    
    def test_hmac_from_bytes_key(self):
        """Test HMAC with bytes key."""
        engine = HMACEngine(
            secret_key=b"bytes_key_12345",
            algorithm=HashAlgorithm.SHA256,
        )
        
        hmac_value = engine.compute_hmac(b"Test data")
        assert hmac_value is not None


class TestHashResult:
    """Tests for HashResult dataclass."""
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        result = HashResult(
            digest_hex="abc123def456",
            algorithm=HashAlgorithm.SHA256,
            scope=HashScope.FULL_FILE,
            byte_count=1024,
            sop_instance_uid="1.2.3.4.5",
        )
        
        d = result.to_dict()
        
        assert d["digest_hex"] == "abc123def456"
        assert d["hash_algo"] == "SHA-256"
        assert d["byte_count"] == 1024
        assert d["scope"] == "full-file"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
