"""
Digital Signature Tests
=======================

Unit tests for the digital signature components.
"""

import pytest
import tempfile
import os
from pathlib import Path
from datetime import datetime, timedelta

from src.hardened.pki_manager import PKIManager, CertificateInfo
from src.hardened.digital_signature import DigitalSignatureService


class TestPKIManager:
    """Tests for PKIManager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        # Generate test PKI
        self.ca_cert_path, self.signing_cert_path, self.signing_key_path = \
            PKIManager.generate_test_pki(
                output_dir=self.temp_dir,
                organization="Test Hospital",
            )
        # Create PKIManager with the generated paths
        self.pki = PKIManager(
            ca_cert_path=self.ca_cert_path,
            signer_cert_path=self.signing_cert_path,
            signer_key_path=self.signing_key_path,
        )
    
    def teardown_method(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_generate_test_pki(self):
        """Test generating test PKI infrastructure."""
        # Files should exist from setup
        assert Path(self.ca_cert_path).exists()
        assert Path(self.signing_cert_path).exists()
        assert Path(self.signing_key_path).exists()
    
    def test_load_certificate(self):
        """Test loading a certificate."""
        cert = self.pki.load_certificate(self.signing_cert_path)
        
        assert cert is not None
        # Should be an x509.Certificate object
        assert hasattr(cert, 'subject')
    
    def test_get_certificate_info(self):
        """Test getting certificate information."""
        # Load the certificate first
        cert = self.pki.load_certificate(self.signing_cert_path)
        
        # Get info from the loaded certificate
        info = self.pki.get_certificate_info(cert)
        
        assert info is not None
        assert "Test Hospital" in info.issuer or "Test Hospital" in info.subject
        assert info.not_valid_before is not None
        assert info.not_valid_after is not None
    
    def test_validate_certificate_chain(self):
        """Test certificate chain validation."""
        # Load certificates
        cert = self.pki.load_certificate(self.signing_cert_path)
        ca_cert = self.pki.load_certificate(self.ca_cert_path)
        
        # Validate chain
        is_valid, message = self.pki.validate_certificate_chain(
            cert=cert,
            trusted_certs=[ca_cert],
        )
        
        assert is_valid
    
    def test_sign_data(self):
        """Test signing data."""
        # The PKI was initialized with signing credentials in setup
        data = b"Data to sign for testing"
        signature = self.pki.sign_data(data)
        
        assert signature is not None
        assert len(signature) > 0
    
    def test_verify_signature(self):
        """Test verifying a signature."""
        data = b"Data to sign and verify"
        signature = self.pki.sign_data(data)
        
        # Load the certificate for verification
        cert = self.pki.load_certificate(self.signing_cert_path)
        
        is_valid = self.pki.verify_signature(data, signature, cert)
        
        assert is_valid
    
    def test_verify_invalid_signature(self):
        """Test that invalid signature is rejected."""
        data = b"Original data"
        signature = self.pki.sign_data(data)
        
        # Load the certificate for verification
        cert = self.pki.load_certificate(self.signing_cert_path)
        
        # Try to verify with different data
        is_valid = self.pki.verify_signature(b"Tampered data", signature, cert)
        
        assert not is_valid
    
    def test_check_expiry(self):
        """Test certificate expiry checking."""
        # Load the certificate
        cert = self.pki.load_certificate(self.signing_cert_path)
        
        # Get info
        info = self.pki.get_certificate_info(cert)
        
        # Certificate should be valid for at least 300 days
        assert info.days_until_expiry > 300
        assert info.is_valid  # is_valid should be True for a fresh cert


class TestDigitalSignatureService:
    """Tests for DigitalSignatureService class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        
        # Generate test PKI
        ca_cert_path, signing_cert_path, signing_key_path = \
            PKIManager.generate_test_pki(
                output_dir=self.temp_dir,
            )
        
        # Create PKIManager with the generated paths
        self.pki = PKIManager(
            ca_cert_path=ca_cert_path,
            signer_cert_path=signing_cert_path,
            signer_key_path=signing_key_path,
        )
        
        # Create DigitalSignatureService
        self.service = DigitalSignatureService(
            pki_manager=self.pki,
        )
    
    def teardown_method(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_service_initialization(self):
        """Test that service initializes correctly."""
        assert self.service is not None
        assert self.service.pki_manager is not None
    
    def test_mac_algorithm(self):
        """Test that MAC algorithm is set."""
        assert self.service.mac_algorithm is not None
    
    def test_profile(self):
        """Test that profile is set."""
        assert self.service.profile is not None


class TestCertificateInfo:
    """Tests for CertificateInfo dataclass."""
    
    def test_is_valid_true(self):
        """Test is_valid when certificate is currently valid."""
        info = CertificateInfo(
            subject="CN=Test",
            issuer="CN=CA",
            serial_number=123456,
            not_valid_before=datetime.now() - timedelta(days=30),
            not_valid_after=datetime.now() + timedelta(days=335),
            is_ca=False,
            key_usage=["digital_signature"],
            thumbprint_sha256="abc123def456",
            pem_data=b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
        )
        
        assert info.is_valid
    
    def test_is_valid_false_expired(self):
        """Test is_valid when certificate has expired."""
        info = CertificateInfo(
            subject="CN=Test",
            issuer="CN=CA",
            serial_number=123456,
            not_valid_before=datetime.now() - timedelta(days=400),
            not_valid_after=datetime.now() - timedelta(days=35),
            is_ca=False,
            key_usage=["digital_signature"],
            thumbprint_sha256="abc123def456",
            pem_data=b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
        )
        
        assert not info.is_valid
    
    def test_days_until_expiry(self):
        """Test days_until_expiry calculation."""
        future_expiry = datetime.now() + timedelta(days=100)
        
        info = CertificateInfo(
            subject="CN=Test",
            issuer="CN=CA",
            serial_number=123456,
            not_valid_before=datetime.now() - timedelta(days=30),
            not_valid_after=future_expiry,
            is_ca=False,
            key_usage=["digital_signature"],
            thumbprint_sha256="abc123def456",
            pem_data=b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
        )
        
        assert 99 <= info.days_until_expiry <= 101  # Allow for timing variance


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
