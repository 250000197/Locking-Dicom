"""
Scope Selector Module
=====================

Determines what data to hash/sign based on use case:
- Full file: Strongest integrity for clinical archives
- Pixel data only: Allows permissible header edits
- Whitelist: Custom element selection

References:
- DICOM PS3.15: Security and System Management Profiles
- DICOM Attribute Confidentiality Profiles
"""

import logging
from enum import Enum
from typing import List, Set, Optional, Dict, Any
from dataclasses import dataclass

try:
    import pydicom
    from pydicom.dataset import Dataset
    from pydicom.tag import Tag
except ImportError:
    raise ImportError("pydicom is required")

from .hash_engine import HashEngine, HashAlgorithm, HashScope, HashResult

logger = logging.getLogger(__name__)


class IntegrityScope(Enum):
    """
    Predefined integrity scopes based on common use cases.
    """
    FULL_FILE = "full-file"
    PIXEL_DATA_ONLY = "pixel-data-only"
    CLINICAL_ESSENTIAL = "clinical-essential"
    CUSTOM = "custom"


@dataclass
class ScopeDefinition:
    """Definition of what elements to include in integrity check."""
    scope_type: IntegrityScope
    include_tags: Set[str]  # Tags to include (hex format: "7FE00010")
    exclude_tags: Set[str]  # Tags to exclude
    description: str


class ScopeSelector:
    """
    Selects and extracts data for integrity verification based on scope.
    
    Supports different scoping strategies:
    1. Full file - strongest integrity, any change detected
    2. Pixel data only - protects image content, allows header changes
    3. Clinical essential - pixel data + immutable clinical attributes
    4. Custom - user-defined element set
    """
    
    # Common DICOM tags by category
    PIXEL_DATA_TAG = "7FE00010"
    
    # Immutable identity tags
    IDENTITY_TAGS = {
        "00080016",  # SOP Class UID
        "00080018",  # SOP Instance UID
        "0020000D",  # Study Instance UID
        "0020000E",  # Series Instance UID
    }
    
    # Clinical content tags (should not change)
    CLINICAL_TAGS = {
        "7FE00010",  # Pixel Data
        "00280010",  # Rows
        "00280011",  # Columns
        "00280100",  # Bits Allocated
        "00280101",  # Bits Stored
        "00280102",  # High Bit
        "00280103",  # Pixel Representation
        "00280004",  # Photometric Interpretation
        "00280002",  # Samples per Pixel
        "00281050",  # Window Center
        "00281051",  # Window Width
        "00180050",  # Slice Thickness
        "00180088",  # Spacing Between Slices
        "00280030",  # Pixel Spacing
        "00201041",  # Slice Location
        "00200032",  # Image Position (Patient)
        "00200037",  # Image Orientation (Patient)
    }
    
    # Tags that commonly change during de-identification
    DEID_VARIABLE_TAGS = {
        "00100010",  # Patient Name
        "00100020",  # Patient ID
        "00100030",  # Patient Birth Date
        "00100040",  # Patient Sex
        "00080050",  # Accession Number
        "00080080",  # Institution Name
        "00080081",  # Institution Address
        "00080090",  # Referring Physician Name
        "00081030",  # Study Description
        "0008103E",  # Series Description
        "00081070",  # Operators' Name
        "00081050",  # Performing Physician Name
    }
    
    # Predefined scope definitions
    SCOPE_DEFINITIONS: Dict[IntegrityScope, ScopeDefinition] = {
        IntegrityScope.FULL_FILE: ScopeDefinition(
            scope_type=IntegrityScope.FULL_FILE,
            include_tags=set(),  # All tags
            exclude_tags=set(),
            description="Full file integrity - any change will be detected",
        ),
        IntegrityScope.PIXEL_DATA_ONLY: ScopeDefinition(
            scope_type=IntegrityScope.PIXEL_DATA_ONLY,
            include_tags={"7FE00010"},
            exclude_tags=set(),
            description="Pixel data only - protects image content, allows header edits",
        ),
        IntegrityScope.CLINICAL_ESSENTIAL: ScopeDefinition(
            scope_type=IntegrityScope.CLINICAL_ESSENTIAL,
            include_tags=CLINICAL_TAGS | IDENTITY_TAGS,
            exclude_tags=DEID_VARIABLE_TAGS,
            description="Clinical essential - pixel data + immutable clinical attributes",
        ),
    }
    
    def __init__(
        self,
        scope: IntegrityScope = IntegrityScope.FULL_FILE,
        custom_include_tags: Optional[Set[str]] = None,
        custom_exclude_tags: Optional[Set[str]] = None,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
    ):
        """
        Initialize scope selector.
        
        Args:
            scope: Predefined scope to use
            custom_include_tags: Tags to include for custom scope
            custom_exclude_tags: Tags to exclude for custom scope
            hash_algorithm: Hash algorithm for computations
        """
        self.scope = scope
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        
        if scope == IntegrityScope.CUSTOM:
            self.scope_definition = ScopeDefinition(
                scope_type=IntegrityScope.CUSTOM,
                include_tags=custom_include_tags or set(),
                exclude_tags=custom_exclude_tags or set(),
                description="Custom scope definition",
            )
        else:
            self.scope_definition = self.SCOPE_DEFINITIONS[scope]
        
        logger.info(f"ScopeSelector initialized: {self.scope_definition.description}")
    
    def get_scope_recommendation(
        self,
        use_case: str,
    ) -> IntegrityScope:
        """
        Get recommended scope based on use case.
        
        Args:
            use_case: Description of use case
            
        Returns:
            Recommended IntegrityScope
        """
        use_case_lower = use_case.lower()
        
        if any(term in use_case_lower for term in ['archive', 'clinical', 'original']):
            return IntegrityScope.FULL_FILE
        
        if any(term in use_case_lower for term in ['de-id', 'deidentif', 'anonymiz']):
            return IntegrityScope.PIXEL_DATA_ONLY
        
        if any(term in use_case_lower for term in ['research', 'share', 'exchange']):
            return IntegrityScope.CLINICAL_ESSENTIAL
        
        return IntegrityScope.FULL_FILE
    
    def extract_scoped_data(
        self,
        ds: Dataset,
    ) -> bytes:
        """
        Extract data from dataset based on configured scope.
        
        Args:
            ds: DICOM dataset
            
        Returns:
            Bytes to hash based on scope
        """
        if self.scope == IntegrityScope.FULL_FILE:
            # For full file, we need the raw file bytes
            raise ValueError(
                "Full file scope requires file path, not dataset. "
                "Use compute_file_hash() instead."
            )
        
        if self.scope == IntegrityScope.PIXEL_DATA_ONLY:
            if not hasattr(ds, 'PixelData'):
                raise ValueError("Dataset has no PixelData")
            return bytes(ds.PixelData)
        
        # For other scopes, concatenate selected element values
        data_parts = []
        include_tags = self.scope_definition.include_tags
        exclude_tags = self.scope_definition.exclude_tags
        
        for elem in ds:
            tag_hex = f"{elem.tag.group:04X}{elem.tag.element:04X}"
            
            # Skip if in exclude list
            if tag_hex in exclude_tags:
                continue
            
            # Include if in include list (or include list is empty = include all)
            if not include_tags or tag_hex in include_tags:
                if elem.VR != 'SQ' and elem.value is not None:
                    if isinstance(elem.value, bytes):
                        data_parts.append(elem.value)
                    else:
                        data_parts.append(str(elem.value).encode('utf-8'))
        
        return b''.join(data_parts)
    
    def compute_scoped_hash(
        self,
        ds: Dataset,
        sop_instance_uid: Optional[str] = None,
    ) -> HashResult:
        """
        Compute hash of scoped data from dataset.
        
        Args:
            ds: DICOM dataset
            sop_instance_uid: Optional SOP Instance UID
            
        Returns:
            HashResult for scoped data
        """
        data = self.extract_scoped_data(ds)
        
        return self.hash_engine.compute_bytes_hash(
            data=data,
            scope=HashScope(self.scope.value),
            sop_instance_uid=sop_instance_uid or str(getattr(ds, 'SOPInstanceUID', '')),
        )
    
    def get_mac_parameters(self) -> Dict[str, Any]:
        """
        Get MAC Parameters for DICOM Digital Signatures.
        
        This corresponds to the MAC Parameters Sequence in DICOM
        Digital Signatures, which specifies the signed element set.
        
        Returns:
            Dictionary with MAC parameters
        """
        return {
            "mac_algorithm": self.hash_engine.algorithm.value,
            "scope": self.scope.value,
            "data_elements_signed": list(self.scope_definition.include_tags),
            "data_elements_excluded": list(self.scope_definition.exclude_tags),
        }
    
    @staticmethod
    def for_clinical_archive() -> 'ScopeSelector':
        """Create scope selector for clinical archive (full file)."""
        return ScopeSelector(scope=IntegrityScope.FULL_FILE)
    
    @staticmethod
    def for_deidentification() -> 'ScopeSelector':
        """Create scope selector for de-identification pipelines."""
        return ScopeSelector(scope=IntegrityScope.PIXEL_DATA_ONLY)
    
    @staticmethod
    def for_clinical_exchange() -> 'ScopeSelector':
        """Create scope selector for clinical data exchange."""
        return ScopeSelector(scope=IntegrityScope.CLINICAL_ESSENTIAL)
