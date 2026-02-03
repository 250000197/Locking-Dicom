"""
Manifest Service Module
=======================

Manages JSON manifests containing cryptographic hashes for DICOM instances.
Manifests are keyed by Study/Series/SOP Instance UIDs for efficient lookup.

Manifest Structure:
{
    "study_uid": "1.2.840...",
    "series_uid": "1.2.840...",
    "instances": [
        {
            "sop_instance_uid": "1.2.840...23",
            "hash_algo": "SHA-256",
            "scope": "full-file",
            "digest_hex": "f4b0e7...3c"
        }
    ],
    "created_at": "2026-02-03T04:30:00Z"
}
"""

import json
import logging
import hashlib
import hmac
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
from dataclasses import dataclass, field, asdict
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)


@dataclass
class InstanceEntry:
    """Entry for a single DICOM instance in the manifest."""
    sop_instance_uid: str
    hash_algo: str
    scope: str
    digest_hex: str
    file_size: Optional[int] = None
    pixel_digest_hex: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class SeriesManifest:
    """Manifest for a DICOM series."""
    series_instance_uid: str
    study_instance_uid: str
    instances: List[InstanceEntry] = field(default_factory=list)
    modality: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    updated_at: Optional[str] = None
    
    def add_instance(self, entry: InstanceEntry):
        """Add an instance entry to the series."""
        self.instances.append(entry)
        self.updated_at = datetime.utcnow().isoformat() + "Z"
    
    def get_instance(self, sop_instance_uid: str) -> Optional[InstanceEntry]:
        """Get instance entry by SOP Instance UID."""
        for inst in self.instances:
            if inst.sop_instance_uid == sop_instance_uid:
                return inst
        return None
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "series_instance_uid": self.series_instance_uid,
            "study_instance_uid": self.study_instance_uid,
            "instances": [inst.to_dict() for inst in self.instances],
            "modality": self.modality,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class Manifest:
    """
    Complete manifest for a DICOM study.
    
    Contains integrity information for all series and instances
    within a study, with optional HMAC for authenticity.
    """
    study_instance_uid: str
    series: Dict[str, SeriesManifest] = field(default_factory=dict)
    patient_id: Optional[str] = None
    accession_number: Optional[str] = None
    study_date: Optional[str] = None
    institution: Optional[str] = None
    manifest_version: str = "1.0"
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    updated_at: Optional[str] = None
    hmac_digest: Optional[str] = None  # For authenticity
    
    def add_series(self, series: SeriesManifest):
        """Add a series manifest."""
        self.series[series.series_instance_uid] = series
        self.updated_at = datetime.utcnow().isoformat() + "Z"
    
    def get_series(self, series_uid: str) -> Optional[SeriesManifest]:
        """Get series by Series Instance UID."""
        return self.series.get(series_uid)
    
    def get_instance(
        self,
        sop_instance_uid: str,
        series_uid: Optional[str] = None,
    ) -> Optional[InstanceEntry]:
        """Get instance entry by SOP Instance UID."""
        if series_uid:
            series = self.get_series(series_uid)
            if series:
                return series.get_instance(sop_instance_uid)
        else:
            for series in self.series.values():
                inst = series.get_instance(sop_instance_uid)
                if inst:
                    return inst
        return None
    
    @property
    def instance_count(self) -> int:
        """Total number of instances in manifest."""
        return sum(len(s.instances) for s in self.series.values())
    
    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "study_instance_uid": self.study_instance_uid,
            "series": {uid: s.to_dict() for uid, s in self.series.items()},
            "patient_id": self.patient_id,
            "accession_number": self.accession_number,
            "study_date": self.study_date,
            "institution": self.institution,
            "manifest_version": self.manifest_version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "hmac_digest": self.hmac_digest,
        }
    
    def to_json(self, indent: int = 2) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'Manifest':
        """Create manifest from dictionary."""
        manifest = cls(
            study_instance_uid=data["study_instance_uid"],
            patient_id=data.get("patient_id"),
            accession_number=data.get("accession_number"),
            study_date=data.get("study_date"),
            institution=data.get("institution"),
            manifest_version=data.get("manifest_version", "1.0"),
            created_at=data.get("created_at", datetime.utcnow().isoformat() + "Z"),
            updated_at=data.get("updated_at"),
            hmac_digest=data.get("hmac_digest"),
        )
        
        # Store the original updated_at value before adding series
        original_updated_at = data.get("updated_at")
        
        for series_uid, series_data in data.get("series", {}).items():
            # Build instance list without triggering updated_at
            instances = []
            for inst_data in series_data.get("instances", []):
                entry = InstanceEntry(
                    sop_instance_uid=inst_data["sop_instance_uid"],
                    hash_algo=inst_data["hash_algo"],
                    scope=inst_data["scope"],
                    digest_hex=inst_data["digest_hex"],
                    file_size=inst_data.get("file_size"),
                    pixel_digest_hex=inst_data.get("pixel_digest_hex"),
                    created_at=inst_data.get("created_at", ""),
                )
                instances.append(entry)
            
            # Create series with instances already populated
            series = SeriesManifest(
                series_instance_uid=series_data["series_instance_uid"],
                study_instance_uid=series_data["study_instance_uid"],
                instances=instances,
                modality=series_data.get("modality"),
                created_at=series_data.get("created_at", ""),
                updated_at=series_data.get("updated_at"),
            )
            
            # Directly add to dict to avoid triggering updated_at
            manifest.series[series.series_instance_uid] = series
        
        # Restore the original updated_at
        manifest.updated_at = original_updated_at
        
        return manifest
    
    @classmethod
    def from_json(cls, json_str: str) -> 'Manifest':
        """Create manifest from JSON string."""
        return cls.from_dict(json.loads(json_str))


class ManifestService:
    """
    Service for creating, storing, and retrieving integrity manifests.
    
    Supports:
    - Local file storage
    - WORM (Write Once Read Many) storage for immutability
    - HMAC signing for authenticity
    """
    
    def __init__(
        self,
        storage_path: Union[str, Path] = "./manifests",
        hmac_secret: Optional[bytes] = None,
        worm_storage = None,
    ):
        """
        Initialize manifest service.
        
        Args:
            storage_path: Local path for manifest storage
            hmac_secret: Secret key for HMAC signing (optional)
            worm_storage: WORM storage backend (optional)
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.hmac_secret = hmac_secret
        self.worm_storage = worm_storage
        
        logger.info(f"ManifestService initialized, storage: {self.storage_path}")
    
    def _get_manifest_path(self, study_uid: str) -> Path:
        """Get path for study manifest file."""
        # Sanitize UID for filesystem
        safe_uid = study_uid.replace(".", "_")
        return self.storage_path / f"manifest_{safe_uid}.json"
    
    def _compute_hmac(self, data: str) -> str:
        """Compute HMAC for manifest data."""
        if not self.hmac_secret:
            return ""
        return hmac.new(
            self.hmac_secret,
            data.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
    
    def _verify_hmac(self, data: str, expected_hmac: str) -> bool:
        """Verify HMAC for manifest data."""
        if not self.hmac_secret or not expected_hmac:
            return True
        computed = self._compute_hmac(data)
        return hmac.compare_digest(computed, expected_hmac)
    
    def create_manifest(
        self,
        study_uid: str,
        patient_id: Optional[str] = None,
        accession_number: Optional[str] = None,
        study_date: Optional[str] = None,
        institution: Optional[str] = None,
    ) -> Manifest:
        """
        Create a new empty manifest for a study.
        
        Args:
            study_uid: Study Instance UID
            patient_id: Patient ID (optional)
            accession_number: Accession number (optional)
            study_date: Study date (optional)
            institution: Institution name (optional)
            
        Returns:
            New Manifest object
        """
        manifest = Manifest(
            study_instance_uid=study_uid,
            patient_id=patient_id,
            accession_number=accession_number,
            study_date=study_date,
            institution=institution,
        )
        
        logger.info(f"Created new manifest for study: {study_uid}")
        return manifest
    
    def add_instance(
        self,
        manifest: Manifest,
        series_uid: str,
        sop_instance_uid: str,
        digest_hex: str,
        hash_algo: str = "SHA-256",
        scope: str = "full-file",
        file_size: Optional[int] = None,
        pixel_digest_hex: Optional[str] = None,
        modality: Optional[str] = None,
    ) -> Manifest:
        """
        Add an instance entry to the manifest.
        
        Args:
            manifest: Manifest to update
            series_uid: Series Instance UID
            sop_instance_uid: SOP Instance UID
            digest_hex: Hash digest
            hash_algo: Hash algorithm used
            scope: Hash scope
            file_size: File size in bytes
            pixel_digest_hex: Pixel data hash (optional)
            modality: Modality (optional)
            
        Returns:
            Updated manifest
        """
        # Get or create series
        series = manifest.get_series(series_uid)
        if not series:
            series = SeriesManifest(
                series_instance_uid=series_uid,
                study_instance_uid=manifest.study_instance_uid,
                modality=modality,
            )
            manifest.add_series(series)
        
        # Create instance entry
        entry = InstanceEntry(
            sop_instance_uid=sop_instance_uid,
            hash_algo=hash_algo,
            scope=scope,
            digest_hex=digest_hex,
            file_size=file_size,
            pixel_digest_hex=pixel_digest_hex,
        )
        
        series.add_instance(entry)
        manifest.updated_at = datetime.utcnow().isoformat() + "Z"
        
        logger.debug(f"Added instance {sop_instance_uid} to manifest")
        return manifest
    
    def save_manifest(
        self,
        manifest: Manifest,
        sign_hmac: bool = True,
    ) -> Path:
        """
        Save manifest to storage.
        
        Args:
            manifest: Manifest to save
            sign_hmac: Whether to compute and add HMAC signature
            
        Returns:
            Path where manifest was saved
        """
        # Compute HMAC if enabled
        if sign_hmac and self.hmac_secret:
            # Create a copy without HMAC for signing
            manifest_copy = Manifest.from_dict(manifest.to_dict())
            manifest_copy.hmac_digest = None
            data_to_sign = manifest_copy.to_json()
            manifest.hmac_digest = self._compute_hmac(data_to_sign)
        
        manifest_path = self._get_manifest_path(manifest.study_instance_uid)
        
        # Save locally
        with open(manifest_path, 'w') as f:
            f.write(manifest.to_json())
        
        # Also save to WORM storage if available
        if self.worm_storage:
            self.worm_storage.store(
                key=f"manifest_{manifest.study_instance_uid}",
                data=manifest.to_json().encode('utf-8'),
            )
        
        logger.info(f"Saved manifest: {manifest_path}, instances: {manifest.instance_count}")
        return manifest_path
    
    def load_manifest(
        self,
        study_uid: str,
        verify_hmac: bool = True,
    ) -> Optional[Manifest]:
        """
        Load manifest from storage.
        
        Args:
            study_uid: Study Instance UID
            verify_hmac: Whether to verify HMAC signature
            
        Returns:
            Manifest if found, None otherwise
        """
        manifest_path = self._get_manifest_path(study_uid)
        
        if not manifest_path.exists():
            logger.warning(f"Manifest not found: {manifest_path}")
            return None
        
        with open(manifest_path, 'r') as f:
            json_data = f.read()
        
        manifest = Manifest.from_json(json_data)
        
        # Verify HMAC if enabled
        if verify_hmac and manifest.hmac_digest and self.hmac_secret:
            manifest_copy = Manifest.from_dict(manifest.to_dict())
            manifest_copy.hmac_digest = None
            data_to_verify = manifest_copy.to_json()
            
            if not self._verify_hmac(data_to_verify, manifest.hmac_digest):
                logger.error(f"HMAC verification failed for manifest: {study_uid}")
                raise ValueError("Manifest HMAC verification failed - possible tampering")
        
        logger.info(f"Loaded manifest: {study_uid}, instances: {manifest.instance_count}")
        return manifest
    
    def get_instance_hash(
        self,
        study_uid: str,
        sop_instance_uid: str,
        series_uid: Optional[str] = None,
    ) -> Optional[str]:
        """
        Get hash for a specific instance.
        
        Args:
            study_uid: Study Instance UID
            sop_instance_uid: SOP Instance UID
            series_uid: Series Instance UID (optional, speeds up lookup)
            
        Returns:
            Hash digest hex string or None
        """
        manifest = self.load_manifest(study_uid)
        if not manifest:
            return None
        
        entry = manifest.get_instance(sop_instance_uid, series_uid)
        if not entry:
            return None
        
        return entry.digest_hex
    
    def verify_instance(
        self,
        study_uid: str,
        sop_instance_uid: str,
        computed_hash: str,
        series_uid: Optional[str] = None,
    ) -> bool:
        """
        Verify an instance hash against manifest.
        
        Args:
            study_uid: Study Instance UID
            sop_instance_uid: SOP Instance UID
            computed_hash: Hash to verify
            series_uid: Series Instance UID (optional)
            
        Returns:
            True if hash matches, False otherwise
        """
        expected_hash = self.get_instance_hash(study_uid, sop_instance_uid, series_uid)
        
        if not expected_hash:
            logger.warning(f"No hash found in manifest for instance: {sop_instance_uid}")
            return False
        
        matches = expected_hash.lower() == computed_hash.lower()
        
        if not matches:
            logger.warning(
                f"Hash mismatch for {sop_instance_uid}: "
                f"expected {expected_hash[:16]}..., got {computed_hash[:16]}..."
            )
        
        return matches
    
    def list_manifests(self) -> List[str]:
        """List all study UIDs with manifests."""
        manifests = []
        for path in self.storage_path.glob("manifest_*.json"):
            # Extract UID from filename
            uid = path.stem.replace("manifest_", "").replace("_", ".")
            manifests.append(uid)
        return manifests
    
    def delete_manifest(self, study_uid: str) -> bool:
        """
        Delete a manifest (only for non-WORM storage).
        
        Args:
            study_uid: Study Instance UID
            
        Returns:
            True if deleted, False if not found
        """
        if self.worm_storage:
            logger.error("Cannot delete manifest from WORM storage")
            raise ValueError("Cannot delete from WORM storage")
        
        manifest_path = self._get_manifest_path(study_uid)
        if manifest_path.exists():
            manifest_path.unlink()
            logger.info(f"Deleted manifest: {study_uid}")
            return True
        return False
