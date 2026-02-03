"""
DICOM Handler Module
====================

Provides DICOM file reading, writing, and manipulation operations
for integrity verification purposes.

References:
- DICOM PS3.10: Media Storage and File Format
- DICOM PS3.5: Data Structures and Encoding
"""

import logging
from pathlib import Path
from typing import Optional, Union, List, Dict, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime

try:
    import pydicom
    from pydicom.dataset import Dataset, FileDataset
    from pydicom.uid import UID
    from pydicom.sequence import Sequence
    from pydicom.tag import Tag
except ImportError:
    raise ImportError("pydicom is required. Install with: pip install pydicom")

from .hash_engine import HashEngine, HashAlgorithm, HashScope, HashResult

logger = logging.getLogger(__name__)


@dataclass
class DicomMetadata:
    """Essential DICOM metadata for integrity tracking."""
    sop_instance_uid: str
    sop_class_uid: str
    study_instance_uid: str
    series_instance_uid: str
    patient_id: Optional[str] = None
    modality: Optional[str] = None
    study_date: Optional[str] = None
    study_time: Optional[str] = None
    accession_number: Optional[str] = None
    institution_name: Optional[str] = None
    transfer_syntax_uid: Optional[str] = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "sop_instance_uid": self.sop_instance_uid,
            "sop_class_uid": self.sop_class_uid,
            "study_instance_uid": self.study_instance_uid,
            "series_instance_uid": self.series_instance_uid,
            "patient_id": self.patient_id,
            "modality": self.modality,
            "study_date": self.study_date,
            "study_time": self.study_time,
            "accession_number": self.accession_number,
            "institution_name": self.institution_name,
            "transfer_syntax_uid": self.transfer_syntax_uid,
        }


@dataclass
class DicomIntegrityInfo:
    """Complete integrity information for a DICOM instance."""
    metadata: DicomMetadata
    file_hash: Optional[HashResult] = None
    pixel_hash: Optional[HashResult] = None
    file_path: Optional[str] = None
    file_size: Optional[int] = None
    has_pixel_data: bool = False
    has_digital_signature: bool = False
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    
    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "metadata": self.metadata.to_dict(),
            "file_hash": self.file_hash.to_dict() if self.file_hash else None,
            "pixel_hash": self.pixel_hash.to_dict() if self.pixel_hash else None,
            "file_path": self.file_path,
            "file_size": self.file_size,
            "has_pixel_data": self.has_pixel_data,
            "has_digital_signature": self.has_digital_signature,
            "created_at": self.created_at,
        }


class DicomHandler:
    """
    Handler for DICOM file operations with integrity support.
    
    Provides methods to:
    - Read DICOM files and extract metadata
    - Extract pixel data for hashing
    - Check for existing digital signatures
    - Prepare DICOM datasets for signing
    """
    
    # Common DICOM tags for integrity tracking
    PIXEL_DATA_TAG = Tag(0x7FE0, 0x0010)
    DIGITAL_SIGNATURES_TAG = Tag(0xFFFA, 0xFFFA)
    
    def __init__(
        self,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
    ):
        """
        Initialize DICOM handler.
        
        Args:
            hash_algorithm: Algorithm for hash computation
        """
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        logger.info(f"DicomHandler initialized with {hash_algorithm.value}")
    
    def read_file(
        self,
        file_path: Union[str, Path],
        stop_before_pixels: bool = False,
    ) -> FileDataset:
        """
        Read a DICOM file.
        
        Args:
            file_path: Path to DICOM file
            stop_before_pixels: If True, don't load pixel data (faster)
            
        Returns:
            pydicom FileDataset
        """
        file_path = Path(file_path)
        logger.debug(f"Reading DICOM file: {file_path}")
        
        ds = pydicom.dcmread(
            str(file_path),
            stop_before_pixels=stop_before_pixels,
        )
        
        return ds
    
    def extract_metadata(
        self,
        ds: Dataset,
    ) -> DicomMetadata:
        """
        Extract essential metadata from DICOM dataset.
        
        Args:
            ds: DICOM dataset
            
        Returns:
            DicomMetadata object
        """
        return DicomMetadata(
            sop_instance_uid=str(ds.SOPInstanceUID) if hasattr(ds, 'SOPInstanceUID') else "",
            sop_class_uid=str(ds.SOPClassUID) if hasattr(ds, 'SOPClassUID') else "",
            study_instance_uid=str(ds.StudyInstanceUID) if hasattr(ds, 'StudyInstanceUID') else "",
            series_instance_uid=str(ds.SeriesInstanceUID) if hasattr(ds, 'SeriesInstanceUID') else "",
            patient_id=str(ds.PatientID) if hasattr(ds, 'PatientID') else None,
            modality=str(ds.Modality) if hasattr(ds, 'Modality') else None,
            study_date=str(ds.StudyDate) if hasattr(ds, 'StudyDate') else None,
            study_time=str(ds.StudyTime) if hasattr(ds, 'StudyTime') else None,
            accession_number=str(ds.AccessionNumber) if hasattr(ds, 'AccessionNumber') else None,
            institution_name=str(ds.InstitutionName) if hasattr(ds, 'InstitutionName') else None,
            transfer_syntax_uid=str(ds.file_meta.TransferSyntaxUID) if hasattr(ds, 'file_meta') and hasattr(ds.file_meta, 'TransferSyntaxUID') else None,
        )
    
    def get_pixel_data(
        self,
        ds: Dataset,
    ) -> Optional[bytes]:
        """
        Extract pixel data from DICOM dataset.
        
        Args:
            ds: DICOM dataset
            
        Returns:
            Pixel data bytes or None if not present
        """
        if not hasattr(ds, 'PixelData'):
            logger.debug("No PixelData in dataset")
            return None
        
        return bytes(ds.PixelData)
    
    def has_digital_signature(
        self,
        ds: Dataset,
    ) -> bool:
        """
        Check if dataset has a Digital Signatures Sequence.
        
        Args:
            ds: DICOM dataset
            
        Returns:
            True if digital signatures present
        """
        return self.DIGITAL_SIGNATURES_TAG in ds
    
    def get_integrity_info(
        self,
        file_path: Union[str, Path],
        compute_file_hash: bool = True,
        compute_pixel_hash: bool = True,
    ) -> DicomIntegrityInfo:
        """
        Get complete integrity information for a DICOM file.
        
        Args:
            file_path: Path to DICOM file
            compute_file_hash: Whether to compute full file hash
            compute_pixel_hash: Whether to compute pixel data hash
            
        Returns:
            DicomIntegrityInfo with all integrity data
        """
        file_path = Path(file_path)
        logger.info(f"Extracting integrity info from: {file_path}")
        
        # Read DICOM dataset
        ds = self.read_file(file_path, stop_before_pixels=False)
        
        # Extract metadata
        metadata = self.extract_metadata(ds)
        
        # Check for pixel data
        pixel_data = self.get_pixel_data(ds)
        has_pixel_data = pixel_data is not None
        
        # Check for existing signatures
        has_signature = self.has_digital_signature(ds)
        
        # Compute hashes
        file_hash = None
        pixel_hash = None
        
        if compute_file_hash:
            file_hash = self.hash_engine.compute_file_hash(
                file_path,
                sop_instance_uid=metadata.sop_instance_uid,
            )
        
        if compute_pixel_hash and pixel_data:
            pixel_hash = self.hash_engine.compute_pixel_data_hash(
                pixel_data,
                sop_instance_uid=metadata.sop_instance_uid,
            )
        
        return DicomIntegrityInfo(
            metadata=metadata,
            file_hash=file_hash,
            pixel_hash=pixel_hash,
            file_path=str(file_path),
            file_size=file_path.stat().st_size,
            has_pixel_data=has_pixel_data,
            has_digital_signature=has_signature,
        )
    
    def get_study_instances(
        self,
        directory: Union[str, Path],
        recursive: bool = True,
    ) -> Dict[str, List[DicomIntegrityInfo]]:
        """
        Scan directory for DICOM files and group by study.
        
        Args:
            directory: Directory to scan
            recursive: Whether to scan subdirectories
            
        Returns:
            Dictionary mapping study UID to list of instance info
        """
        directory = Path(directory)
        studies: Dict[str, List[DicomIntegrityInfo]] = {}
        
        pattern = "**/*.dcm" if recursive else "*.dcm"
        
        for dcm_file in directory.glob(pattern):
            try:
                info = self.get_integrity_info(dcm_file)
                study_uid = info.metadata.study_instance_uid
                
                if study_uid not in studies:
                    studies[study_uid] = []
                
                studies[study_uid].append(info)
                
            except Exception as e:
                logger.warning(f"Failed to process {dcm_file}: {e}")
        
        logger.info(f"Found {len(studies)} studies with {sum(len(v) for v in studies.values())} instances")
        return studies
    
    def verify_instance(
        self,
        file_path: Union[str, Path],
        expected_file_hash: Optional[str] = None,
        expected_pixel_hash: Optional[str] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Verify integrity of a DICOM instance.
        
        Args:
            file_path: Path to DICOM file
            expected_file_hash: Expected full file hash
            expected_pixel_hash: Expected pixel data hash
            
        Returns:
            Tuple of (is_valid, details_dict)
        """
        file_path = Path(file_path)
        details = {
            "file_path": str(file_path),
            "file_hash_valid": None,
            "pixel_hash_valid": None,
            "errors": [],
        }
        
        try:
            info = self.get_integrity_info(
                file_path,
                compute_file_hash=expected_file_hash is not None,
                compute_pixel_hash=expected_pixel_hash is not None,
            )
            
            details["computed_file_hash"] = info.file_hash.digest_hex if info.file_hash else None
            details["computed_pixel_hash"] = info.pixel_hash.digest_hex if info.pixel_hash else None
            
            # Verify file hash
            if expected_file_hash and info.file_hash:
                details["file_hash_valid"] = (
                    info.file_hash.digest_hex.lower() == expected_file_hash.lower()
                )
                if not details["file_hash_valid"]:
                    details["errors"].append("File hash mismatch")
            
            # Verify pixel hash
            if expected_pixel_hash and info.pixel_hash:
                details["pixel_hash_valid"] = (
                    info.pixel_hash.digest_hex.lower() == expected_pixel_hash.lower()
                )
                if not details["pixel_hash_valid"]:
                    details["errors"].append("Pixel data hash mismatch")
            
            is_valid = all(
                v is True or v is None
                for v in [details["file_hash_valid"], details["pixel_hash_valid"]]
            )
            
            return is_valid, details
            
        except Exception as e:
            logger.error(f"Verification failed for {file_path}: {e}")
            details["errors"].append(str(e))
            return False, details


def extract_pixel_hash(file_path: Union[str, Path]) -> str:
    """
    Convenience function to compute SHA-256 hash of pixel data.
    
    This is the recommended function for quick pixel data hashing
    as shown in the problem statement pseudo-code.
    
    Args:
        file_path: Path to DICOM file
        
    Returns:
        SHA-256 hex digest of pixel data
    """
    import hashlib
    ds = pydicom.dcmread(str(file_path), stop_before_pixels=False)
    pixel_bytes = ds.PixelData
    digest = hashlib.sha256(pixel_bytes).hexdigest()
    logger.info(f"SOP Instance UID: {ds.SOPInstanceUID}, Pixel Hash: {digest}")
    return digest
