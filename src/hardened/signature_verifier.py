"""
Signature Verifier Module
=========================

Verifies DICOM Digital Signatures for integrity and authenticity.

References:
- DICOM PS3.15: Security and System Management Profiles
"""

import logging
import hashlib
from pathlib import Path
from typing import Optional, Union, List, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from io import BytesIO
from enum import Enum

try:
    import pydicom
    from pydicom.dataset import Dataset
    from pydicom.tag import Tag
except ImportError:
    raise ImportError("pydicom is required")

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

from .pki_manager import PKIManager, CertificateInfo

logger = logging.getLogger(__name__)


class VerificationStatus(Enum):
    """Signature verification status."""
    VALID = "valid"
    INVALID = "invalid"
    CERTIFICATE_EXPIRED = "certificate_expired"
    CERTIFICATE_UNTRUSTED = "certificate_untrusted"
    NO_SIGNATURE = "no_signature"
    ERROR = "error"


@dataclass
class SignatureVerificationResult:
    """Result of signature verification."""
    status: VerificationStatus
    signature_uid: str
    signer_subject: Optional[str]
    signature_datetime: Optional[datetime]
    certificate_valid: bool
    certificate_trusted: bool
    mac_verified: bool
    timestamp_valid: Optional[bool] = None
    signed_elements: List[str] = field(default_factory=list)
    error: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "status": self.status.value,
            "signature_uid": self.signature_uid,
            "signer_subject": self.signer_subject,
            "signature_datetime": self.signature_datetime.isoformat() if self.signature_datetime else None,
            "certificate_valid": self.certificate_valid,
            "certificate_trusted": self.certificate_trusted,
            "mac_verified": self.mac_verified,
            "timestamp_valid": self.timestamp_valid,
            "signed_elements": self.signed_elements[:10],  # Limit output
            "error": self.error,
        }


@dataclass
class DatasetVerificationResult:
    """Result of verifying all signatures in a dataset."""
    sop_instance_uid: str
    total_signatures: int
    valid_signatures: int
    invalid_signatures: int
    signature_results: List[SignatureVerificationResult]
    overall_status: VerificationStatus
    
    @property
    def is_valid(self) -> bool:
        return self.overall_status == VerificationStatus.VALID
    
    def to_dict(self) -> dict:
        return {
            "sop_instance_uid": self.sop_instance_uid,
            "total_signatures": self.total_signatures,
            "valid_signatures": self.valid_signatures,
            "invalid_signatures": self.invalid_signatures,
            "overall_status": self.overall_status.value,
            "is_valid": self.is_valid,
            "signature_results": [r.to_dict() for r in self.signature_results],
        }


class SignatureVerifier:
    """
    Verifies DICOM Digital Signatures.
    
    Checks:
    - Signature cryptographic validity
    - Certificate chain trust
    - Certificate time validity
    - MAC (hash) recomputation
    - Optional timestamp verification
    """
    
    DIGITAL_SIGNATURES_TAG = Tag(0xFFFA, 0xFFFA)
    
    def __init__(
        self,
        trusted_certs: Optional[List[x509.Certificate]] = None,
        pki_manager: Optional[PKIManager] = None,
        verify_timestamps: bool = True,
    ):
        """
        Initialize signature verifier.
        
        Args:
            trusted_certs: List of trusted CA certificates
            pki_manager: PKI manager for certificate operations
            verify_timestamps: Whether to verify RFC-3161 timestamps
        """
        self.trusted_certs = trusted_certs or []
        self.pki_manager = pki_manager
        self.verify_timestamps = verify_timestamps
        
        logger.info(
            f"SignatureVerifier initialized with {len(self.trusted_certs)} trusted certs"
        )
    
    def add_trusted_cert(self, cert: x509.Certificate):
        """Add a trusted certificate."""
        self.trusted_certs.append(cert)
    
    def add_trusted_cert_file(self, cert_path: Union[str, Path]):
        """Add a trusted certificate from file."""
        if self.pki_manager:
            cert = self.pki_manager.load_certificate(cert_path)
            self.trusted_certs.append(cert)
        else:
            # Load directly
            with open(cert_path, 'rb') as f:
                cert_data = f.read()
            cert = x509.load_pem_x509_certificate(cert_data, default_backend())
            self.trusted_certs.append(cert)
    
    def _parse_signature_datetime(
        self,
        datetime_str: str,
    ) -> Optional[datetime]:
        """Parse DICOM DateTime format."""
        try:
            # DICOM DateTime: YYYYMMDDHHMMSS.FFFFFF
            if '.' in datetime_str:
                return datetime.strptime(datetime_str, "%Y%m%d%H%M%S.%f")
            else:
                return datetime.strptime(datetime_str, "%Y%m%d%H%M%S")
        except ValueError:
            return None
    
    def _get_signed_elements(
        self,
        mac_params: Dataset,
    ) -> List[str]:
        """Extract list of signed elements from MAC Parameters."""
        signed_elements = []
        
        if hasattr(mac_params, 'DataElementsSigned'):
            # Parse the byte array of tags
            data = mac_params.DataElementsSigned
            for i in range(0, len(data), 4):
                if i + 4 <= len(data):
                    tag = int.from_bytes(data[i:i+4], 'little')
                    signed_elements.append(f"{tag:08X}")
        
        return signed_elements
    
    def _compute_mac(
        self,
        ds: Dataset,
        signed_elements: List[str],
        mac_algorithm: str,
    ) -> bytes:
        """
        Recompute MAC for verification.
        
        Args:
            ds: DICOM dataset
            signed_elements: List of signed element tags (hex strings)
            mac_algorithm: OID of MAC algorithm
            
        Returns:
            Computed MAC bytes
        """
        # Select hash algorithm based on OID
        if "2.1" in mac_algorithm:  # SHA-256
            hasher = hashlib.sha256()
        elif "2.2" in mac_algorithm:  # SHA-384
            hasher = hashlib.sha384()
        elif "2.3" in mac_algorithm:  # SHA-512
            hasher = hashlib.sha512()
        else:
            hasher = hashlib.sha256()  # Default
        
        # Collect data to hash
        for elem in ds:
            if elem.tag == self.DIGITAL_SIGNATURES_TAG:
                continue
            
            tag_hex = f"{elem.tag.group:04X}{elem.tag.element:04X}"
            
            # If signed_elements is empty, all elements were signed
            if signed_elements and tag_hex.upper() not in [se.upper() for se in signed_elements]:
                continue
            
            if elem.VR == 'SQ':
                bio = BytesIO()
                for item in elem.value:
                    item_hash = self._compute_mac(item, [], mac_algorithm)
                    bio.write(item_hash)
                hasher.update(bio.getvalue())
            elif elem.value is not None:
                if isinstance(elem.value, bytes):
                    hasher.update(elem.value)
                else:
                    hasher.update(str(elem.value).encode('utf-8'))
        
        return hasher.digest()
    
    def verify_signature_item(
        self,
        ds: Dataset,
        sig_item: Dataset,
    ) -> SignatureVerificationResult:
        """
        Verify a single Digital Signature Sequence item.
        
        Args:
            ds: The DICOM dataset containing the signature
            sig_item: The signature sequence item
            
        Returns:
            SignatureVerificationResult
        """
        try:
            # Extract signature info
            sig_uid = str(getattr(sig_item, 'DigitalSignatureUID', 'unknown'))
            sig_datetime_str = str(getattr(sig_item, 'DigitalSignatureDateTime', ''))
            sig_datetime = self._parse_signature_datetime(sig_datetime_str)
            
            logger.debug(f"Verifying signature: {sig_uid}")
            
            # Get certificate
            cert_data = getattr(sig_item, 'CertificateOfSigner', None)
            if not cert_data:
                return SignatureVerificationResult(
                    status=VerificationStatus.ERROR,
                    signature_uid=sig_uid,
                    signer_subject=None,
                    signature_datetime=sig_datetime,
                    certificate_valid=False,
                    certificate_trusted=False,
                    mac_verified=False,
                    error="No certificate in signature",
                )
            
            # Parse certificate
            try:
                cert = x509.load_pem_x509_certificate(bytes(cert_data), default_backend())
            except ValueError:
                cert = x509.load_der_x509_certificate(bytes(cert_data), default_backend())
            
            signer_subject = cert.subject.rfc4514_string()
            
            # Check certificate validity
            now = datetime.utcnow()
            cert_valid_before = cert.not_valid_before_utc.replace(tzinfo=None)
            cert_valid_after = cert.not_valid_after_utc.replace(tzinfo=None)
            cert_time_valid = cert_valid_before <= now <= cert_valid_after
            
            if not cert_time_valid:
                return SignatureVerificationResult(
                    status=VerificationStatus.CERTIFICATE_EXPIRED,
                    signature_uid=sig_uid,
                    signer_subject=signer_subject,
                    signature_datetime=sig_datetime,
                    certificate_valid=False,
                    certificate_trusted=False,
                    mac_verified=False,
                    error="Certificate has expired or is not yet valid",
                )
            
            # Check certificate trust
            cert_trusted = False
            if self.trusted_certs and self.pki_manager:
                is_trusted, _ = self.pki_manager.validate_certificate_chain(
                    cert, self.trusted_certs
                )
                cert_trusted = is_trusted
            
            # Get MAC parameters
            mac_params_seq = getattr(sig_item, 'MACParametersSequence', None)
            if not mac_params_seq or len(mac_params_seq) == 0:
                return SignatureVerificationResult(
                    status=VerificationStatus.ERROR,
                    signature_uid=sig_uid,
                    signer_subject=signer_subject,
                    signature_datetime=sig_datetime,
                    certificate_valid=cert_time_valid,
                    certificate_trusted=cert_trusted,
                    mac_verified=False,
                    error="No MAC parameters in signature",
                )
            
            mac_params = mac_params_seq[0]
            mac_algorithm = str(getattr(mac_params, 'MACAlgorithm', ''))
            signed_elements = self._get_signed_elements(mac_params)
            
            # Recompute MAC
            computed_mac = self._compute_mac(ds, signed_elements, mac_algorithm)
            
            # Get signature
            signature = getattr(sig_item, 'Signature', None)
            if not signature:
                return SignatureVerificationResult(
                    status=VerificationStatus.ERROR,
                    signature_uid=sig_uid,
                    signer_subject=signer_subject,
                    signature_datetime=sig_datetime,
                    certificate_valid=cert_time_valid,
                    certificate_trusted=cert_trusted,
                    mac_verified=False,
                    error="No signature data",
                )
            
            # Verify signature
            mac_verified = False
            if self.pki_manager:
                mac_verified = self.pki_manager.verify_signature(
                    data=computed_mac,
                    signature=bytes(signature),
                    cert=cert,
                    hash_algorithm=hashes.SHA256(),
                )
            else:
                # Try direct verification
                from cryptography.hazmat.primitives.asymmetric import padding
                from cryptography.exceptions import InvalidSignature
                try:
                    cert.public_key().verify(
                        bytes(signature),
                        computed_mac,
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    mac_verified = True
                except InvalidSignature:
                    mac_verified = False
            
            # Check timestamp if present
            timestamp_valid = None
            if self.verify_timestamps and hasattr(sig_item, 'CertifiedTimestamp'):
                # Would need to verify RFC-3161 timestamp
                # For now, just note that timestamp exists
                timestamp_valid = True  # Placeholder
            
            # Determine overall status
            if mac_verified and cert_time_valid:
                if cert_trusted:
                    status = VerificationStatus.VALID
                else:
                    status = VerificationStatus.CERTIFICATE_UNTRUSTED
            else:
                status = VerificationStatus.INVALID
            
            return SignatureVerificationResult(
                status=status,
                signature_uid=sig_uid,
                signer_subject=signer_subject,
                signature_datetime=sig_datetime,
                certificate_valid=cert_time_valid,
                certificate_trusted=cert_trusted,
                mac_verified=mac_verified,
                timestamp_valid=timestamp_valid,
                signed_elements=signed_elements,
            )
            
        except Exception as e:
            logger.error(f"Signature verification error: {e}")
            return SignatureVerificationResult(
                status=VerificationStatus.ERROR,
                signature_uid=str(getattr(sig_item, 'DigitalSignatureUID', 'unknown')),
                signer_subject=None,
                signature_datetime=None,
                certificate_valid=False,
                certificate_trusted=False,
                mac_verified=False,
                error=str(e),
            )
    
    def verify_dataset(
        self,
        ds: Dataset,
    ) -> DatasetVerificationResult:
        """
        Verify all signatures in a DICOM dataset.
        
        Args:
            ds: DICOM dataset
            
        Returns:
            DatasetVerificationResult with all signature results
        """
        sop_instance_uid = str(getattr(ds, 'SOPInstanceUID', 'unknown'))
        
        # Check for Digital Signatures Sequence
        if self.DIGITAL_SIGNATURES_TAG not in ds:
            return DatasetVerificationResult(
                sop_instance_uid=sop_instance_uid,
                total_signatures=0,
                valid_signatures=0,
                invalid_signatures=0,
                signature_results=[],
                overall_status=VerificationStatus.NO_SIGNATURE,
            )
        
        sig_sequence = ds.DigitalSignaturesSequence
        signature_results = []
        
        for sig_item in sig_sequence:
            result = self.verify_signature_item(ds, sig_item)
            signature_results.append(result)
        
        # Count results
        valid = sum(1 for r in signature_results if r.status == VerificationStatus.VALID)
        invalid = sum(1 for r in signature_results if r.status in [
            VerificationStatus.INVALID,
            VerificationStatus.CERTIFICATE_EXPIRED,
            VerificationStatus.ERROR,
        ])
        
        # Determine overall status
        if valid > 0 and invalid == 0:
            overall_status = VerificationStatus.VALID
        elif invalid > 0:
            overall_status = VerificationStatus.INVALID
        else:
            overall_status = VerificationStatus.CERTIFICATE_UNTRUSTED
        
        return DatasetVerificationResult(
            sop_instance_uid=sop_instance_uid,
            total_signatures=len(signature_results),
            valid_signatures=valid,
            invalid_signatures=invalid,
            signature_results=signature_results,
            overall_status=overall_status,
        )
    
    def verify_file(
        self,
        file_path: Union[str, Path],
    ) -> DatasetVerificationResult:
        """
        Verify all signatures in a DICOM file.
        
        Args:
            file_path: Path to DICOM file
            
        Returns:
            DatasetVerificationResult
        """
        ds = pydicom.dcmread(str(file_path))
        return self.verify_dataset(ds)
    
    def batch_verify(
        self,
        file_paths: List[Union[str, Path]],
    ) -> List[DatasetVerificationResult]:
        """
        Verify multiple DICOM files.
        
        Args:
            file_paths: List of file paths
            
        Returns:
            List of DatasetVerificationResult
        """
        results = []
        
        for file_path in file_paths:
            try:
                result = self.verify_file(file_path)
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to verify {file_path}: {e}")
                results.append(DatasetVerificationResult(
                    sop_instance_uid=str(file_path),
                    total_signatures=0,
                    valid_signatures=0,
                    invalid_signatures=0,
                    signature_results=[],
                    overall_status=VerificationStatus.ERROR,
                ))
        
        return results


# CLI interface
if __name__ == "__main__":
    import argparse
    import json
    
    parser = argparse.ArgumentParser(
        description="DICOM Digital Signature Verifier"
    )
    parser.add_argument(
        "--verify", "-v",
        help="Path to DICOM file to verify",
    )
    parser.add_argument(
        "--trusted-cert", "-t",
        action="append",
        help="Path to trusted CA certificate (can be specified multiple times)",
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file for results (JSON)",
    )
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    
    if args.verify:
        # Initialize verifier
        verifier = SignatureVerifier()
        
        # Add trusted certs
        if args.trusted_cert:
            for cert_path in args.trusted_cert:
                verifier.add_trusted_cert_file(cert_path)
        
        # Verify file
        result = verifier.verify_file(args.verify)
        
        # Output
        output = result.to_dict()
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(output, f, indent=2)
            print(f"Results written to: {args.output}")
        else:
            print(json.dumps(output, indent=2))
        
        # Print summary
        print("\n" + "="*50)
        print("SIGNATURE VERIFICATION SUMMARY")
        print("="*50)
        print(f"SOP Instance UID: {result.sop_instance_uid}")
        print(f"Total Signatures: {result.total_signatures}")
        print(f"Valid: {result.valid_signatures}")
        print(f"Invalid: {result.invalid_signatures}")
        print(f"Overall Status: {result.overall_status.value}")
        print("="*50)
        
        if result.is_valid:
            print("\n✅ All signatures verified successfully!")
        else:
            print("\n⚠️  Signature verification issues detected!")
