"""
DICOMweb Handler Module
=======================

Handles DICOMweb (STOW-RS, WADO-RS) operations with integrity verification.

References:
- DICOM PS3.18: Web Services
- DICOMweb Standard
"""

import logging
import json
from pathlib import Path
from typing import Optional, List, Dict, Any, Union, Tuple
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import pydicom
    from pydicom.dataset import Dataset
except ImportError:
    raise ImportError("pydicom is required")

from ..core.hash_engine import HashEngine, HashAlgorithm
from ..audit.atna_logger import ATNALogger

logger = logging.getLogger(__name__)


@dataclass
class DICOMwebResult:
    """Result of a DICOMweb operation."""
    success: bool
    status_code: int
    study_instance_uid: Optional[str] = None
    series_instance_uid: Optional[str] = None
    sop_instance_uid: Optional[str] = None
    file_hash: Optional[str] = None
    response_data: Optional[Dict] = None
    error: Optional[str] = None
    elapsed_ms: float = 0
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "status_code": self.status_code,
            "study_instance_uid": self.study_instance_uid,
            "series_instance_uid": self.series_instance_uid,
            "sop_instance_uid": self.sop_instance_uid,
            "file_hash": self.file_hash[:16] + "..." if self.file_hash else None,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


class DICOMwebClient:
    """
    DICOMweb client for STOW-RS and WADO-RS operations.
    
    Supports HTTPS with integrity verification.
    """
    
    # DICOMweb content types
    DICOM_JSON = "application/dicom+json"
    DICOM_BINARY = "application/dicom"
    MULTIPART_RELATED = "multipart/related"
    
    def __init__(
        self,
        base_url: str,
        auth: Optional[Tuple[str, str]] = None,
        bearer_token: Optional[str] = None,
        verify_ssl: bool = True,
        timeout: int = 300,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        audit_logger: Optional[ATNALogger] = None,
    ):
        """
        Initialize DICOMweb client.
        
        Args:
            base_url: Base URL of DICOMweb server
            auth: Basic auth credentials (username, password)
            bearer_token: Bearer token for OAuth
            verify_ssl: Whether to verify SSL certificates
            timeout: Request timeout in seconds
            hash_algorithm: Hash algorithm for integrity
            audit_logger: ATNA audit logger
        """
        self.base_url = base_url.rstrip('/')
        self.auth = auth
        self.bearer_token = bearer_token
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.hash_algorithm = hash_algorithm
        self.audit_logger = audit_logger
        
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        
        # Create session with retry
        self.session = requests.Session()
        retry = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        # Set auth
        if auth:
            self.session.auth = auth
        
        logger.info(f"DICOMwebClient initialized: {base_url}")
    
    def _get_headers(self, content_type: Optional[str] = None) -> Dict[str, str]:
        """Get request headers."""
        headers = {}
        
        if content_type:
            headers["Content-Type"] = content_type
        
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        
        headers["Accept"] = f"{self.DICOM_JSON}, {self.MULTIPART_RELATED}"
        
        return headers
    
    def stow_instance(
        self,
        file_path: Union[str, Path],
        study_uid: Optional[str] = None,
    ) -> DICOMwebResult:
        """
        Store a DICOM instance using STOW-RS.
        
        Args:
            file_path: Path to DICOM file
            study_uid: Study Instance UID (optional, can override)
            
        Returns:
            DICOMwebResult with outcome
        """
        file_path = Path(file_path)
        start_time = datetime.utcnow()
        
        try:
            # Read DICOM file
            ds = pydicom.dcmread(str(file_path))
            
            actual_study_uid = study_uid or str(ds.StudyInstanceUID)
            series_uid = str(ds.SeriesInstanceUID)
            sop_instance_uid = str(ds.SOPInstanceUID)
            
            # Compute hash
            hash_result = self.hash_engine.compute_file_hash(file_path)
            
            # Build STOW-RS URL
            url = f"{self.base_url}/studies"
            if study_uid:
                url = f"{self.base_url}/studies/{study_uid}"
            
            # Read file bytes
            with open(file_path, 'rb') as f:
                file_data = f.read()
            
            # Create multipart request
            boundary = "----DICOMwebBoundary"
            content_type = f'multipart/related; type="application/dicom"; boundary={boundary}'
            
            body = (
                f"--{boundary}\r\n"
                f"Content-Type: application/dicom\r\n"
                f"\r\n"
            ).encode('utf-8')
            body += file_data
            body += f"\r\n--{boundary}--\r\n".encode('utf-8')
            
            # Send request
            headers = self._get_headers()
            headers["Content-Type"] = content_type
            
            response = self.session.post(
                url,
                data=body,
                headers=headers,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            success = response.status_code in [200, 201]
            
            # Parse response
            response_data = None
            if response.content:
                try:
                    response_data = response.json()
                except:
                    pass
            
            # Audit log
            if self.audit_logger:
                self.audit_logger.log_dicom_transfer(
                    study_uid=actual_study_uid,
                    sop_instance_uid=sop_instance_uid,
                    source_ae="DICOMwebClient",
                    dest_ae=self.base_url,
                    success=success,
                )
            
            if success:
                logger.info(f"STOW-RS success: {sop_instance_uid}")
            else:
                logger.warning(f"STOW-RS failed: {response.status_code}")
            
            return DICOMwebResult(
                success=success,
                status_code=response.status_code,
                study_instance_uid=actual_study_uid,
                series_instance_uid=series_uid,
                sop_instance_uid=sop_instance_uid,
                file_hash=hash_result.digest_hex,
                response_data=response_data,
                elapsed_ms=elapsed,
            )
            
        except Exception as e:
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            logger.error(f"STOW-RS error: {e}")
            
            return DICOMwebResult(
                success=False,
                status_code=0,
                error=str(e),
                elapsed_ms=elapsed,
            )
    
    def wado_instance(
        self,
        study_uid: str,
        series_uid: str,
        instance_uid: str,
        output_path: Optional[Union[str, Path]] = None,
    ) -> DICOMwebResult:
        """
        Retrieve a DICOM instance using WADO-RS.
        
        Args:
            study_uid: Study Instance UID
            series_uid: Series Instance UID
            instance_uid: SOP Instance UID
            output_path: Path to save retrieved file
            
        Returns:
            DICOMwebResult with outcome
        """
        start_time = datetime.utcnow()
        
        try:
            # Build WADO-RS URL
            url = (
                f"{self.base_url}/studies/{study_uid}"
                f"/series/{series_uid}/instances/{instance_uid}"
            )
            
            headers = self._get_headers()
            headers["Accept"] = self.DICOM_BINARY
            
            response = self.session.get(
                url,
                headers=headers,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if response.status_code != 200:
                return DICOMwebResult(
                    success=False,
                    status_code=response.status_code,
                    study_instance_uid=study_uid,
                    series_instance_uid=series_uid,
                    sop_instance_uid=instance_uid,
                    error=f"HTTP {response.status_code}",
                    elapsed_ms=elapsed,
                )
            
            # Extract DICOM data from multipart response
            dicom_data = self._extract_dicom_from_multipart(response)
            
            if not dicom_data:
                return DICOMwebResult(
                    success=False,
                    status_code=response.status_code,
                    error="Failed to extract DICOM data from response",
                    elapsed_ms=elapsed,
                )
            
            # Compute hash
            hash_result = self.hash_engine.compute_bytes_hash(dicom_data)
            
            # Save if output path specified
            if output_path:
                output_path = Path(output_path)
                output_path.parent.mkdir(parents=True, exist_ok=True)
                with open(output_path, 'wb') as f:
                    f.write(dicom_data)
                logger.info(f"WADO-RS saved: {output_path}")
            
            logger.info(f"WADO-RS success: {instance_uid}")
            
            return DICOMwebResult(
                success=True,
                status_code=response.status_code,
                study_instance_uid=study_uid,
                series_instance_uid=series_uid,
                sop_instance_uid=instance_uid,
                file_hash=hash_result.digest_hex,
                elapsed_ms=elapsed,
            )
            
        except Exception as e:
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            logger.error(f"WADO-RS error: {e}")
            
            return DICOMwebResult(
                success=False,
                status_code=0,
                study_instance_uid=study_uid,
                series_instance_uid=series_uid,
                sop_instance_uid=instance_uid,
                error=str(e),
                elapsed_ms=elapsed,
            )
    
    def _extract_dicom_from_multipart(
        self,
        response: requests.Response,
    ) -> Optional[bytes]:
        """Extract DICOM data from multipart response."""
        content_type = response.headers.get("Content-Type", "")
        
        if "multipart" not in content_type:
            # Single part response
            return response.content
        
        # Parse multipart
        try:
            # Find boundary
            boundary = None
            for part in content_type.split(";"):
                part = part.strip()
                if part.startswith("boundary="):
                    boundary = part.split("=", 1)[1].strip('"')
                    break
            
            if not boundary:
                return response.content
            
            # Split by boundary
            parts = response.content.split(f"--{boundary}".encode())
            
            for part in parts:
                if b"application/dicom" in part:
                    # Find start of DICOM data (after headers)
                    header_end = part.find(b"\r\n\r\n")
                    if header_end > 0:
                        return part[header_end + 4:]
            
            return None
            
        except Exception as e:
            logger.warning(f"Failed to parse multipart: {e}")
            return response.content
    
    def search_studies(
        self,
        patient_id: Optional[str] = None,
        patient_name: Optional[str] = None,
        study_date: Optional[str] = None,
        modality: Optional[str] = None,
    ) -> List[Dict]:
        """
        Search for studies using QIDO-RS.
        
        Args:
            patient_id: Patient ID to search
            patient_name: Patient name to search
            study_date: Study date (YYYYMMDD or range)
            modality: Modality to filter
            
        Returns:
            List of study metadata dictionaries
        """
        params = {}
        if patient_id:
            params["PatientID"] = patient_id
        if patient_name:
            params["PatientName"] = patient_name
        if study_date:
            params["StudyDate"] = study_date
        if modality:
            params["ModalitiesInStudy"] = modality
        
        url = f"{self.base_url}/studies"
        
        headers = self._get_headers()
        headers["Accept"] = self.DICOM_JSON
        
        try:
            response = self.session.get(
                url,
                params=params,
                headers=headers,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                logger.warning(f"QIDO-RS failed: {response.status_code}")
                return []
                
        except Exception as e:
            logger.error(f"QIDO-RS error: {e}")
            return []


class DICOMwebHandler:
    """
    DICOMweb server handler for STOW-RS with integrity verification.
    
    Provides endpoints for receiving DICOM instances and verifying integrity.
    """
    
    def __init__(
        self,
        storage_path: Union[str, Path] = "./received",
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        audit_logger: Optional[ATNALogger] = None,
        on_receive_callback: Optional[callable] = None,
    ):
        """
        Initialize DICOMweb handler.
        
        Args:
            storage_path: Directory to store received files
            hash_algorithm: Hash algorithm for integrity
            audit_logger: ATNA audit logger
            on_receive_callback: Callback when file is received
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.hash_algorithm = hash_algorithm
        self.audit_logger = audit_logger
        self.on_receive_callback = on_receive_callback
        
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        
        logger.info(f"DICOMwebHandler initialized: storage={storage_path}")
    
    def handle_stow(
        self,
        dicom_data: bytes,
        content_type: str,
    ) -> Dict[str, Any]:
        """
        Handle STOW-RS request.
        
        Args:
            dicom_data: Raw DICOM data (possibly multipart)
            content_type: Content-Type header
            
        Returns:
            Response dictionary
        """
        try:
            # Parse DICOM data
            ds = pydicom.dcmread(BytesIO(dicom_data))
            
            sop_instance_uid = str(ds.SOPInstanceUID)
            study_uid = str(ds.StudyInstanceUID)
            series_uid = str(ds.SeriesInstanceUID)
            
            # Save file
            file_path = self.storage_path / f"{sop_instance_uid}.dcm"
            ds.save_as(str(file_path))
            
            # Compute hash
            hash_result = self.hash_engine.compute_file_hash(file_path)
            
            logger.info(f"STOW received: {sop_instance_uid}, hash={hash_result.digest_hex[:16]}...")
            
            # Callback
            if self.on_receive_callback:
                self.on_receive_callback({
                    "file_path": str(file_path),
                    "sop_instance_uid": sop_instance_uid,
                    "study_instance_uid": study_uid,
                    "series_instance_uid": series_uid,
                    "file_hash": hash_result.digest_hex,
                })
            
            # Audit log
            if self.audit_logger:
                self.audit_logger.log_dicom_transfer(
                    study_uid=study_uid,
                    sop_instance_uid=sop_instance_uid,
                    source_ae="DICOMwebClient",
                    dest_ae="DICOMwebHandler",
                    success=True,
                )
            
            return {
                "00081190": {  # RetrieveURL
                    "vr": "UR",
                    "Value": [f"/studies/{study_uid}/series/{series_uid}/instances/{sop_instance_uid}"]
                },
                "00081199": {  # ReferencedSOPSequence
                    "vr": "SQ",
                    "Value": [{
                        "00081150": {"vr": "UI", "Value": [str(ds.SOPClassUID)]},
                        "00081155": {"vr": "UI", "Value": [sop_instance_uid]},
                    }]
                },
            }
            
        except Exception as e:
            logger.error(f"STOW handler error: {e}")
            return {
                "error": str(e),
                "status": "failed",
            }
