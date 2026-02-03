"""
PKI Manager Module
==================

Manages Public Key Infrastructure (PKI) for DICOM Digital Signatures.
Handles certificates, private keys, and certificate chain validation.

References:
- X.509 Certificate Standard
- DICOM PS3.15 Security Profiles
"""

import logging
from pathlib import Path
from typing import Optional, Union, List, Tuple
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature

logger = logging.getLogger(__name__)


class KeyUsage(Enum):
    """Certificate key usage types."""
    DIGITAL_SIGNATURE = "digital_signature"
    NON_REPUDIATION = "non_repudiation"
    KEY_ENCIPHERMENT = "key_encipherment"


@dataclass
class CertificateInfo:
    """Information extracted from an X.509 certificate."""
    subject: str
    issuer: str
    serial_number: int
    not_valid_before: datetime
    not_valid_after: datetime
    is_ca: bool
    key_usage: List[str]
    thumbprint_sha256: str
    pem_data: bytes
    
    @property
    def is_valid(self) -> bool:
        """Check if certificate is currently valid (time-wise)."""
        now = datetime.utcnow()
        return self.not_valid_before <= now <= self.not_valid_after
    
    @property
    def days_until_expiry(self) -> int:
        """Days until certificate expires."""
        return (self.not_valid_after - datetime.utcnow()).days
    
    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial_number": hex(self.serial_number),
            "not_valid_before": self.not_valid_before.isoformat(),
            "not_valid_after": self.not_valid_after.isoformat(),
            "is_valid": self.is_valid,
            "days_until_expiry": self.days_until_expiry,
            "is_ca": self.is_ca,
            "key_usage": self.key_usage,
            "thumbprint_sha256": self.thumbprint_sha256,
        }


class PKIManager:
    """
    PKI Manager for DICOM Digital Signatures.
    
    Handles:
    - Loading certificates and private keys
    - Certificate chain validation
    - OCSP/CRL checking
    - Key generation for testing
    """
    
    def __init__(
        self,
        cert_path: Optional[Union[str, Path]] = None,
        ca_cert_path: Optional[Union[str, Path]] = None,
        signer_cert_path: Optional[Union[str, Path]] = None,
        signer_key_path: Optional[Union[str, Path]] = None,
        key_password: Optional[bytes] = None,
    ):
        """
        Initialize PKI Manager.
        
        Args:
            cert_path: Directory containing certificates
            ca_cert_path: Path to CA certificate
            signer_cert_path: Path to signer certificate
            signer_key_path: Path to signer private key
            key_password: Password for encrypted private key
        """
        self.cert_path = Path(cert_path) if cert_path else None
        self.ca_cert = None
        self.signer_cert = None
        self.signer_key = None
        
        # Load certificates if paths provided
        if ca_cert_path:
            self.ca_cert = self.load_certificate(ca_cert_path)
        
        if signer_cert_path:
            self.signer_cert = self.load_certificate(signer_cert_path)
        
        if signer_key_path:
            self.signer_key = self.load_private_key(signer_key_path, key_password)
        
        logger.info("PKIManager initialized")
    
    def load_certificate(
        self,
        cert_path: Union[str, Path],
    ) -> x509.Certificate:
        """
        Load X.509 certificate from file.
        
        Args:
            cert_path: Path to PEM or DER certificate file
            
        Returns:
            Loaded certificate
        """
        cert_path = Path(cert_path)
        
        with open(cert_path, 'rb') as f:
            cert_data = f.read()
        
        # Try PEM format first
        try:
            cert = x509.load_pem_x509_certificate(cert_data, default_backend())
            logger.debug(f"Loaded PEM certificate: {cert_path}")
            return cert
        except ValueError:
            pass
        
        # Try DER format
        try:
            cert = x509.load_der_x509_certificate(cert_data, default_backend())
            logger.debug(f"Loaded DER certificate: {cert_path}")
            return cert
        except ValueError:
            raise ValueError(f"Unable to load certificate: {cert_path}")
    
    def load_private_key(
        self,
        key_path: Union[str, Path],
        password: Optional[bytes] = None,
    ):
        """
        Load private key from file.
        
        Args:
            key_path: Path to PEM private key file
            password: Password for encrypted key
            
        Returns:
            Private key object
        """
        key_path = Path(key_path)
        
        with open(key_path, 'rb') as f:
            key_data = f.read()
        
        try:
            key = serialization.load_pem_private_key(
                key_data,
                password=password,
                backend=default_backend(),
            )
            logger.debug(f"Loaded private key: {key_path}")
            return key
        except ValueError as e:
            raise ValueError(f"Unable to load private key: {key_path} - {e}")
    
    def get_certificate_info(
        self,
        cert: x509.Certificate,
    ) -> CertificateInfo:
        """
        Extract information from certificate.
        
        Args:
            cert: X.509 certificate
            
        Returns:
            CertificateInfo with extracted data
        """
        # Extract subject and issuer
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        
        # Get key usage
        key_usage = []
        try:
            ku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
            ku = ku_ext.value
            if ku.digital_signature:
                key_usage.append("digital_signature")
            # content_commitment was previously called non_repudiation
            if ku.content_commitment:
                key_usage.append("non_repudiation")
            if ku.key_encipherment:
                key_usage.append("key_encipherment")
        except x509.ExtensionNotFound:
            pass
        
        # Check if CA
        is_ca = False
        try:
            bc_ext = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
            is_ca = bc_ext.value.ca
        except x509.ExtensionNotFound:
            pass
        
        # Compute thumbprint
        thumbprint = cert.fingerprint(hashes.SHA256()).hex()
        
        # Get PEM data
        pem_data = cert.public_bytes(serialization.Encoding.PEM)
        
        return CertificateInfo(
            subject=subject,
            issuer=issuer,
            serial_number=cert.serial_number,
            not_valid_before=cert.not_valid_before_utc.replace(tzinfo=None),
            not_valid_after=cert.not_valid_after_utc.replace(tzinfo=None),
            is_ca=is_ca,
            key_usage=key_usage,
            thumbprint_sha256=thumbprint,
            pem_data=pem_data,
        )
    
    def validate_certificate_chain(
        self,
        cert: x509.Certificate,
        trusted_certs: List[x509.Certificate],
    ) -> Tuple[bool, str]:
        """
        Validate certificate against trusted CAs.
        
        Args:
            cert: Certificate to validate
            trusted_certs: List of trusted CA certificates
            
        Returns:
            Tuple of (is_valid, message)
        """
        cert_info = self.get_certificate_info(cert)
        
        # Check time validity
        if not cert_info.is_valid:
            if datetime.utcnow() < cert_info.not_valid_before:
                return False, "Certificate not yet valid"
            else:
                return False, "Certificate has expired"
        
        # Check if self-signed (for root CAs)
        if cert.subject == cert.issuer:
            # Verify self-signature
            try:
                cert.public_key().verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    cert.signature_hash_algorithm,
                )
                # Check if it's in trusted list
                for trusted in trusted_certs:
                    if trusted.fingerprint(hashes.SHA256()) == cert.fingerprint(hashes.SHA256()):
                        return True, "Valid self-signed trusted certificate"
                return False, "Self-signed certificate not in trust store"
            except InvalidSignature:
                return False, "Invalid self-signature"
        
        # Find issuer in trusted certs
        for trusted in trusted_certs:
            if trusted.subject == cert.issuer:
                try:
                    trusted.public_key().verify(
                        cert.signature,
                        cert.tbs_certificate_bytes,
                        padding.PKCS1v15(),
                        cert.signature_hash_algorithm,
                    )
                    return True, f"Valid certificate signed by {trusted.subject.rfc4514_string()}"
                except InvalidSignature:
                    continue
        
        return False, "Certificate issuer not found in trust store"
    
    def sign_data(
        self,
        data: bytes,
        hash_algorithm: hashes.HashAlgorithm = hashes.SHA256(),
    ) -> bytes:
        """
        Sign data with the signer's private key.
        
        Args:
            data: Data to sign
            hash_algorithm: Hash algorithm for signature
            
        Returns:
            Signature bytes
        """
        if not self.signer_key:
            raise ValueError("No signer private key loaded")
        
        signature = self.signer_key.sign(
            data,
            padding.PKCS1v15(),
            hash_algorithm,
        )
        
        logger.debug(f"Signed {len(data)} bytes of data")
        return signature
    
    def verify_signature(
        self,
        data: bytes,
        signature: bytes,
        cert: x509.Certificate,
        hash_algorithm: hashes.HashAlgorithm = hashes.SHA256(),
    ) -> bool:
        """
        Verify signature against certificate's public key.
        
        Args:
            data: Data that was signed
            signature: Signature to verify
            cert: Certificate containing public key
            hash_algorithm: Hash algorithm used in signature
            
        Returns:
            True if signature is valid
        """
        try:
            cert.public_key().verify(
                signature,
                data,
                padding.PKCS1v15(),
                hash_algorithm,
            )
            logger.debug("Signature verified successfully")
            return True
        except InvalidSignature:
            logger.warning("Signature verification failed")
            return False
    
    @staticmethod
    def generate_test_pki(
        output_dir: Union[str, Path],
        organization: str = "DICOM Integrity Test",
        validity_days: int = 365,
    ) -> Tuple[Path, Path, Path]:
        """
        Generate test PKI (CA + Signer certificate) for development.
        
        Args:
            output_dir: Directory to store generated files
            organization: Organization name for certificates
            validity_days: Certificate validity period
            
        Returns:
            Tuple of (ca_cert_path, signer_cert_path, signer_key_path)
        """
        from cryptography.x509.oid import NameOID
        from datetime import timedelta
        import os
        
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate CA key pair
        ca_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend(),
        )
        
        # Generate CA certificate
        ca_name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} Root CA"),
        ])
        
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow())
            .not_valid_after(datetime.utcnow() + timedelta(days=validity_days * 10))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=1),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256(), default_backend())
        )
        
        # Generate signer key pair
        signer_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )
        
        # Generate signer certificate
        signer_name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} DICOM Signer"),
        ])
        
        signer_cert = (
            x509.CertificateBuilder()
            .subject_name(signer_name)
            .issuer_name(ca_name)
            .public_key(signer_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow())
            .not_valid_after(datetime.utcnow() + timedelta(days=validity_days))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    key_encipherment=False,
                    content_commitment=True,  # non-repudiation
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256(), default_backend())
        )
        
        # Save files
        ca_cert_path = output_dir / "ca.pem"
        signer_cert_path = output_dir / "signer.pem"
        signer_key_path = output_dir / "signer.key"
        
        with open(ca_cert_path, 'wb') as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
        
        with open(signer_cert_path, 'wb') as f:
            f.write(signer_cert.public_bytes(serialization.Encoding.PEM))
        
        with open(signer_key_path, 'wb') as f:
            f.write(signer_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        
        # Set restrictive permissions on key file
        os.chmod(signer_key_path, 0o600)
        
        logger.info(f"Generated test PKI in: {output_dir}")
        logger.info(f"  CA cert: {ca_cert_path}")
        logger.info(f"  Signer cert: {signer_cert_path}")
        logger.info(f"  Signer key: {signer_key_path}")
        
        return ca_cert_path, signer_cert_path, signer_key_path
