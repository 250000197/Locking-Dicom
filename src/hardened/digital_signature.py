"""
Digital Signature Module
========================

Implements DICOM Digital Signatures (PS3.15) for tamper-evidence
and origin authenticity.

Adds Digital Signatures Sequence (FFFA,FFFA) to DICOM datasets
with cryptographic signatures over selected elements.

References:
- DICOM PS3.15: Security and System Management Profiles
- DICOM PS3.5: Data Structures and Encoding
"""

import logging
import hashlib
from pathlib import Path
from typing import Optional, Union, List, Set
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from io import BytesIO

try:
    import pydicom
    from pydicom.dataset import Dataset, FileDataset
    from pydicom.sequence import Sequence
    from pydicom.dataelem import DataElement
    from pydicom.tag import Tag
    from pydicom.uid import UID
except ImportError:
    raise ImportError("pydicom is required")

from cryptography.hazmat.primitives import hashes

from .pki_manager import PKIManager

logger = logging.getLogger(__name__)


class SignatureProfile(Enum):
    """
    DICOM Digital Signature Profiles (PS3.15).
    """
    # Base RSA Digital Signature Profile
    BASE_RSA = "base_rsa"
    
    # Creator RSA Digital Signature Profile - signs specific creator-related attributes
    CREATOR_RSA = "creator_rsa"
    
    # Authorization Digital Signature Profile - for approvals/authorizations
    AUTHORIZATION = "authorization"
    
    # SR RSA Digital Signature Profile - for Structured Reports
    SR_RSA = "sr_rsa"


class MACAlgorithm(Enum):
    """
    MAC (Message Authentication Code) algorithms for DICOM signatures.
    """
    RIPEMD160 = "1.3.36.3.2.1"  # RIPEMD-160
    MD5 = "1.2.840.113549.2.5"  # MD5 (deprecated)
    SHA1 = "1.2.840.10040.4.3"  # SHA-1 (deprecated)
    SHA256 = "2.16.840.1.101.3.4.2.1"  # SHA-256 (recommended)
    SHA384 = "2.16.840.1.101.3.4.2.2"  # SHA-384
    SHA512 = "2.16.840.1.101.3.4.2.3"  # SHA-512


@dataclass
class SignatureResult:
    """Result of signing a DICOM dataset."""
    success: bool
    sop_instance_uid: str
    signature_uid: str
    signed_elements: List[str]
    mac_algorithm: str
    certificate_thumbprint: str
    signature_datetime: str
    error: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "sop_instance_uid": self.sop_instance_uid,
            "signature_uid": self.signature_uid,
            "signed_elements": self.signed_elements,
            "mac_algorithm": self.mac_algorithm,
            "certificate_thumbprint": self.certificate_thumbprint[:16] + "...",
            "signature_datetime": self.signature_datetime,
            "error": self.error,
        }


class DigitalSignatureService:
    """
    Service for creating DICOM Digital Signatures.
    
    Implements DICOM PS3.15 Digital Signature profiles to provide:
    - Tamper evidence
    - Origin authenticity
    - Non-repudiation
    
    The signature is embedded in the DICOM dataset as a 
    Digital Signatures Sequence (FFFA,FFFA).
    """
    
    # DICOM tags for Digital Signature
    DIGITAL_SIGNATURES_TAG = Tag(0xFFFA, 0xFFFA)  # Digital Signatures Sequence
    MAC_PARAMETERS_TAG = Tag(0x4FFE, 0x0001)  # MAC Parameters Sequence
    
    # Elements typically included in signatures
    PIXEL_DATA_TAG = "7FE00010"
    
    # Base set of elements for Creator profile
    CREATOR_ELEMENTS = {
        "00080016",  # SOP Class UID
        "00080018",  # SOP Instance UID
        "00080020",  # Study Date
        "00080030",  # Study Time
        "00080050",  # Accession Number
        "00080060",  # Modality
        "00080090",  # Referring Physician's Name
        "00100010",  # Patient's Name
        "00100020",  # Patient ID
        "00100030",  # Patient's Birth Date
        "00100040",  # Patient's Sex
        "0020000D",  # Study Instance UID
        "0020000E",  # Series Instance UID
        "00200010",  # Study ID
        "00200011",  # Series Number
        "00200013",  # Instance Number
    }
    
    # Pixel data set (for signing image content)
    PIXEL_DATA_ELEMENTS = {
        "7FE00010",  # Pixel Data
        "00280010",  # Rows
        "00280011",  # Columns
        "00280100",  # Bits Allocated
        "00280101",  # Bits Stored
        "00280102",  # High Bit
        "00280103",  # Pixel Representation
        "00280004",  # Photometric Interpretation
        "00280002",  # Samples per Pixel
    }
    
    def __init__(
        self,
        pki_manager: PKIManager,
        profile: SignatureProfile = SignatureProfile.BASE_RSA,
        mac_algorithm: MACAlgorithm = MACAlgorithm.SHA256,
        include_pixel_data: bool = True,
    ):
        """
        Initialize Digital Signature Service.
        
        Args:
            pki_manager: PKI manager with signing credentials
            profile: Signature profile to use
            mac_algorithm: MAC algorithm for signature
            include_pixel_data: Whether to include pixel data in signature
        """
        self.pki_manager = pki_manager
        self.profile = profile
        self.mac_algorithm = mac_algorithm
        self.include_pixel_data = include_pixel_data
        
        # Determine elements to sign based on profile
        self.elements_to_sign = self._get_elements_for_profile(profile)
        if include_pixel_data:
            self.elements_to_sign.update(self.PIXEL_DATA_ELEMENTS)
        
        logger.info(
            f"DigitalSignatureService initialized: "
            f"profile={profile.value}, mac={mac_algorithm.value}"
        )
    
    def _get_elements_for_profile(
        self,
        profile: SignatureProfile,
    ) -> Set[str]:
        """Get set of elements to sign for a profile."""
        if profile == SignatureProfile.CREATOR_RSA:
            return self.CREATOR_ELEMENTS.copy()
        elif profile == SignatureProfile.SR_RSA:
            # SR profile includes content sequence
            elements = self.CREATOR_ELEMENTS.copy()
            elements.add("0040A730")  # Content Sequence
            return elements
        else:
            # Base profile - sign all elements
            return set()  # Empty means all elements
    
    def _compute_mac(
        self,
        ds: Dataset,
        elements_to_sign: Set[str],
    ) -> bytes:
        """
        Compute MAC (hash) over signed elements.
        
        Args:
            ds: DICOM dataset
            elements_to_sign: Set of tag hex strings to include
            
        Returns:
            MAC digest bytes
        """
        # Select hash algorithm
        if self.mac_algorithm == MACAlgorithm.SHA256:
            hasher = hashlib.sha256()
        elif self.mac_algorithm == MACAlgorithm.SHA384:
            hasher = hashlib.sha384()
        elif self.mac_algorithm == MACAlgorithm.SHA512:
            hasher = hashlib.sha512()
        else:
            hasher = hashlib.sha256()  # Default
        
        # Collect data to hash
        data_parts = []
        
        for elem in ds:
            # Skip the Digital Signatures Sequence itself
            if elem.tag == self.DIGITAL_SIGNATURES_TAG:
                continue
            
            tag_hex = f"{elem.tag.group:04X}{elem.tag.element:04X}"
            
            # If elements_to_sign is empty, sign all elements
            # Otherwise, only sign specified elements
            if elements_to_sign and tag_hex not in elements_to_sign:
                continue
            
            # Get element bytes
            if elem.VR == 'SQ':
                # For sequences, encode the whole sequence
                bio = BytesIO()
                for item in elem.value:
                    # Recursively include sequence items
                    item_mac = self._compute_mac(item, set())
                    bio.write(item_mac)
                data_parts.append(bio.getvalue())
            elif elem.value is not None:
                if isinstance(elem.value, bytes):
                    data_parts.append(elem.value)
                else:
                    data_parts.append(str(elem.value).encode('utf-8'))
        
        # Compute hash
        for part in data_parts:
            hasher.update(part)
        
        return hasher.digest()
    
    def _create_mac_parameters_sequence(
        self,
        elements_to_sign: Set[str],
    ) -> Dataset:
        """
        Create MAC Parameters Sequence item.
        
        This specifies which elements were signed and the MAC algorithm.
        """
        mac_params = Dataset()
        
        # MAC ID Number
        mac_params.MACIDNumber = 1
        
        # MAC Calculation Transfer Syntax UID - Explicit VR Little Endian
        mac_params.MACCalculationTransferSyntaxUID = "1.2.840.10008.1.2.1"
        
        # MAC Algorithm
        mac_params.MACAlgorithm = self.mac_algorithm.value
        
        # Data Elements Signed - list of attribute tags
        if elements_to_sign:
            # Convert hex strings to tag format
            signed_tags = [
                int(tag, 16) for tag in elements_to_sign
            ]
            mac_params.DataElementsSigned = bytes(
                b''.join(t.to_bytes(4, 'little') for t in signed_tags)
            )
        
        return mac_params
    
    def _create_digital_signature_item(
        self,
        mac_digest: bytes,
        signature: bytes,
        certificate_pem: bytes,
        signature_datetime: datetime,
    ) -> Dataset:
        """
        Create a Digital Signature Sequence item.
        """
        sig_item = Dataset()
        
        # Digital Signature UID - unique identifier for this signature
        sig_item.DigitalSignatureUID = pydicom.uid.generate_uid()
        
        # Digital Signature DateTime
        sig_item.DigitalSignatureDateTime = signature_datetime.strftime("%Y%m%d%H%M%S.%f")
        
        # Certificate Type - X509_1993_SIG
        sig_item.CertificateType = "X509_1993_SIG"
        
        # Certificate of Signer
        sig_item.CertificateOfSigner = certificate_pem
        
        # Signature
        sig_item.Signature = signature
        
        # MAC Parameters Sequence
        mac_params = self._create_mac_parameters_sequence(self.elements_to_sign)
        sig_item.MACParametersSequence = Sequence([mac_params])
        
        return sig_item
    
    def sign_dataset(
        self,
        ds: Dataset,
        timestamp_token: Optional[bytes] = None,
    ) -> SignatureResult:
        """
        Sign a DICOM dataset.
        
        Adds Digital Signatures Sequence to the dataset with
        a cryptographic signature over the specified elements.
        
        Args:
            ds: DICOM dataset to sign
            timestamp_token: Optional RFC-3161 timestamp token
            
        Returns:
            SignatureResult with outcome
        """
        try:
            sop_instance_uid = str(getattr(ds, 'SOPInstanceUID', 'unknown'))
            signature_datetime = datetime.utcnow()
            
            logger.info(f"Signing dataset: {sop_instance_uid}")
            
            # Compute MAC over elements
            mac_digest = self._compute_mac(ds, self.elements_to_sign)
            
            # Sign the MAC with private key
            signature = self.pki_manager.sign_data(
                mac_digest,
                hashes.SHA256(),
            )
            
            # Get signer certificate
            cert_info = self.pki_manager.get_certificate_info(
                self.pki_manager.signer_cert
            )
            
            # Create Digital Signature Sequence item
            sig_item = self._create_digital_signature_item(
                mac_digest=mac_digest,
                signature=signature,
                certificate_pem=cert_info.pem_data,
                signature_datetime=signature_datetime,
            )
            
            # Add timestamp if provided
            if timestamp_token:
                # Store timestamp in Certified Timestamp
                sig_item.CertifiedTimestamp = timestamp_token
                sig_item.CertifiedTimestampType = "CMS_TSP"
            
            # Add or update Digital Signatures Sequence
            if self.DIGITAL_SIGNATURES_TAG in ds:
                ds.DigitalSignaturesSequence.append(sig_item)
            else:
                ds.DigitalSignaturesSequence = Sequence([sig_item])
            
            logger.info(f"Signed dataset {sop_instance_uid} successfully")
            
            return SignatureResult(
                success=True,
                sop_instance_uid=sop_instance_uid,
                signature_uid=str(sig_item.DigitalSignatureUID),
                signed_elements=list(self.elements_to_sign) if self.elements_to_sign else ["ALL"],
                mac_algorithm=self.mac_algorithm.value,
                certificate_thumbprint=cert_info.thumbprint_sha256,
                signature_datetime=signature_datetime.isoformat(),
            )
            
        except Exception as e:
            logger.error(f"Failed to sign dataset: {e}")
            return SignatureResult(
                success=False,
                sop_instance_uid=str(getattr(ds, 'SOPInstanceUID', 'unknown')),
                signature_uid="",
                signed_elements=[],
                mac_algorithm=self.mac_algorithm.value,
                certificate_thumbprint="",
                signature_datetime="",
                error=str(e),
            )
    
    def sign_file(
        self,
        file_path: Union[str, Path],
        output_path: Optional[Union[str, Path]] = None,
        timestamp_token: Optional[bytes] = None,
    ) -> SignatureResult:
        """
        Sign a DICOM file.
        
        Args:
            file_path: Path to DICOM file
            output_path: Output path (overwrites input if not specified)
            timestamp_token: Optional RFC-3161 timestamp token
            
        Returns:
            SignatureResult with outcome
        """
        file_path = Path(file_path)
        output_path = Path(output_path) if output_path else file_path
        
        # Read DICOM file
        ds = pydicom.dcmread(str(file_path))
        
        # Sign dataset
        result = self.sign_dataset(ds, timestamp_token)
        
        if result.success:
            # Save signed file
            ds.save_as(str(output_path))
            logger.info(f"Saved signed file: {output_path}")
        
        return result
    
    def batch_sign(
        self,
        file_paths: List[Union[str, Path]],
        output_dir: Optional[Union[str, Path]] = None,
    ) -> List[SignatureResult]:
        """
        Sign multiple DICOM files.
        
        Args:
            file_paths: List of file paths
            output_dir: Output directory (overwrites input if not specified)
            
        Returns:
            List of SignatureResult
        """
        results = []
        output_dir = Path(output_dir) if output_dir else None
        
        for file_path in file_paths:
            file_path = Path(file_path)
            
            if output_dir:
                output_path = output_dir / file_path.name
            else:
                output_path = None
            
            result = self.sign_file(file_path, output_path)
            results.append(result)
        
        successful = sum(1 for r in results if r.success)
        logger.info(f"Batch signing complete: {successful}/{len(results)} successful")
        
        return results


# CLI interface
if __name__ == "__main__":
    import argparse
    import json
    
    parser = argparse.ArgumentParser(
        description="DICOM Digital Signature Tool"
    )
    parser.add_argument(
        "--sign", "-s",
        help="Path to DICOM file to sign",
    )
    parser.add_argument(
        "--output", "-o",
        help="Output path for signed file",
    )
    parser.add_argument(
        "--cert", "-c",
        required=True,
        help="Path to signer certificate (PEM)",
    )
    parser.add_argument(
        "--key", "-k",
        required=True,
        help="Path to signer private key (PEM)",
    )
    parser.add_argument(
        "--ca",
        help="Path to CA certificate (PEM)",
    )
    parser.add_argument(
        "--profile", "-p",
        default="base_rsa",
        choices=["base_rsa", "creator_rsa", "sr_rsa"],
        help="Signature profile",
    )
    parser.add_argument(
        "--generate-test-pki",
        help="Generate test PKI in specified directory",
    )
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    
    if args.generate_test_pki:
        # Generate test PKI
        ca_path, cert_path, key_path = PKIManager.generate_test_pki(
            args.generate_test_pki
        )
        print(f"Generated test PKI:")
        print(f"  CA: {ca_path}")
        print(f"  Cert: {cert_path}")
        print(f"  Key: {key_path}")
    
    elif args.sign:
        # Initialize PKI
        pki = PKIManager(
            ca_cert_path=args.ca,
            signer_cert_path=args.cert,
            signer_key_path=args.key,
        )
        
        # Initialize signature service
        profile_map = {
            "base_rsa": SignatureProfile.BASE_RSA,
            "creator_rsa": SignatureProfile.CREATOR_RSA,
            "sr_rsa": SignatureProfile.SR_RSA,
        }
        
        svc = DigitalSignatureService(
            pki_manager=pki,
            profile=profile_map[args.profile],
        )
        
        # Sign file
        result = svc.sign_file(args.sign, args.output)
        print(json.dumps(result.to_dict(), indent=2))
