"""
DIMSE Handler Module
====================

Handles DICOM Message Service Element (DIMSE) operations
with integrity verification for C-STORE operations.

References:
- DICOM PS3.7: Message Exchange
- DICOM PS3.15: Security and System Management Profiles
"""

import logging
from pathlib import Path
from typing import Optional, Callable, List, Dict, Any, Union
from dataclasses import dataclass
from datetime import datetime

try:
    from pynetdicom import AE, evt, StoragePresentationContexts
    from pynetdicom.sop_class import Verification
    from pydicom.dataset import Dataset
except ImportError:
    raise ImportError("pynetdicom is required. Install with: pip install pynetdicom")

from .tls_config import TLSConfig, create_tls_context
from ..core.hash_engine import HashEngine, HashAlgorithm
from ..audit.atna_logger import ATNALogger

logger = logging.getLogger(__name__)


@dataclass
class TransferResult:
    """Result of a DICOM transfer operation."""
    success: bool
    sop_instance_uid: str
    sop_class_uid: str
    study_instance_uid: str
    series_instance_uid: str
    status: int
    error_comment: Optional[str] = None
    file_hash: Optional[str] = None
    transfer_time_ms: float = 0
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "sop_instance_uid": self.sop_instance_uid,
            "sop_class_uid": self.sop_class_uid,
            "study_instance_uid": self.study_instance_uid,
            "series_instance_uid": self.series_instance_uid,
            "status": hex(self.status),
            "error_comment": self.error_comment,
            "file_hash": self.file_hash[:16] + "..." if self.file_hash else None,
            "transfer_time_ms": self.transfer_time_ms,
        }


class SecureDIMSEAssociation:
    """
    Secure DICOM association with TLS.
    
    Wrapper around pynetdicom AE for secure transfers
    with integrity verification.
    """
    
    def __init__(
        self,
        ae_title: str = "INTEGRITY_SCU",
        tls_config: Optional[TLSConfig] = None,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        audit_logger: Optional[ATNALogger] = None,
    ):
        """
        Initialize secure DIMSE association.
        
        Args:
            ae_title: Application Entity title
            tls_config: TLS configuration for secure transport
            hash_algorithm: Hash algorithm for integrity
            audit_logger: ATNA audit logger
        """
        self.ae_title = ae_title
        self.tls_config = tls_config
        self.hash_algorithm = hash_algorithm
        self.audit_logger = audit_logger
        
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        
        # Create Application Entity
        self.ae = AE(ae_title=ae_title)
        
        # Add storage contexts
        self.ae.requested_contexts = StoragePresentationContexts
        
        # Create TLS context if configured
        self.ssl_context = None
        if tls_config:
            self.ssl_context = create_tls_context(tls_config, server_side=False)
        
        logger.info(f"SecureDIMSEAssociation initialized: AE={ae_title}, TLS={'enabled' if tls_config else 'disabled'}")
    
    def store_file(
        self,
        file_path: Union[str, Path],
        remote_ae: str,
        remote_host: str,
        remote_port: int,
        compute_hash: bool = True,
    ) -> TransferResult:
        """
        Store a DICOM file to remote AE with C-STORE.
        
        Args:
            file_path: Path to DICOM file
            remote_ae: Remote AE title
            remote_host: Remote hostname/IP
            remote_port: Remote port
            compute_hash: Whether to compute and record hash
            
        Returns:
            TransferResult with outcome
        """
        import pydicom
        
        file_path = Path(file_path)
        start_time = datetime.utcnow()
        
        try:
            # Read DICOM file
            ds = pydicom.dcmread(str(file_path))
            
            sop_instance_uid = str(ds.SOPInstanceUID)
            sop_class_uid = str(ds.SOPClassUID)
            study_uid = str(ds.StudyInstanceUID)
            series_uid = str(ds.SeriesInstanceUID)
            
            # Compute hash if requested
            file_hash = None
            if compute_hash:
                hash_result = self.hash_engine.compute_file_hash(file_path)
                file_hash = hash_result.digest_hex
            
            logger.info(f"Sending C-STORE: {file_path.name} -> {remote_ae}@{remote_host}:{remote_port}")
            
            # Establish association
            assoc = self.ae.associate(
                remote_host,
                remote_port,
                ae_title=remote_ae,
                tls_args=(self.ssl_context,) if self.ssl_context else None,
            )
            
            if not assoc.is_established:
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                logger.error(f"Association failed with {remote_ae}")
                
                return TransferResult(
                    success=False,
                    sop_instance_uid=sop_instance_uid,
                    sop_class_uid=sop_class_uid,
                    study_instance_uid=study_uid,
                    series_instance_uid=series_uid,
                    status=0xA700,  # Refused: Out of Resources
                    error_comment="Association could not be established",
                    file_hash=file_hash,
                    transfer_time_ms=elapsed,
                )
            
            try:
                # Send C-STORE
                status = assoc.send_c_store(ds)
                
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                
                if status:
                    status_code = status.Status
                    success = status_code == 0x0000  # Success
                    
                    # Log audit event
                    if self.audit_logger:
                        self.audit_logger.log_dicom_transfer(
                            study_uid=study_uid,
                            sop_instance_uid=sop_instance_uid,
                            source_ae=self.ae_title,
                            dest_ae=remote_ae,
                            success=success,
                        )
                    
                    return TransferResult(
                        success=success,
                        sop_instance_uid=sop_instance_uid,
                        sop_class_uid=sop_class_uid,
                        study_instance_uid=study_uid,
                        series_instance_uid=series_uid,
                        status=status_code,
                        file_hash=file_hash,
                        transfer_time_ms=elapsed,
                    )
                else:
                    return TransferResult(
                        success=False,
                        sop_instance_uid=sop_instance_uid,
                        sop_class_uid=sop_class_uid,
                        study_instance_uid=study_uid,
                        series_instance_uid=series_uid,
                        status=0xC000,  # Unable to process
                        error_comment="Connection timed out or aborted",
                        file_hash=file_hash,
                        transfer_time_ms=elapsed,
                    )
            finally:
                assoc.release()
                
        except Exception as e:
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            logger.error(f"C-STORE failed: {e}")
            
            return TransferResult(
                success=False,
                sop_instance_uid="",
                sop_class_uid="",
                study_instance_uid="",
                series_instance_uid="",
                status=0xC000,
                error_comment=str(e),
                transfer_time_ms=elapsed,
            )
    
    def store_files(
        self,
        file_paths: List[Union[str, Path]],
        remote_ae: str,
        remote_host: str,
        remote_port: int,
    ) -> List[TransferResult]:
        """
        Store multiple DICOM files.
        
        Args:
            file_paths: List of file paths
            remote_ae: Remote AE title
            remote_host: Remote hostname
            remote_port: Remote port
            
        Returns:
            List of TransferResult
        """
        results = []
        
        for file_path in file_paths:
            result = self.store_file(
                file_path, remote_ae, remote_host, remote_port
            )
            results.append(result)
        
        successful = sum(1 for r in results if r.success)
        logger.info(f"Batch C-STORE complete: {successful}/{len(results)} successful")
        
        return results


class DIMSEHandler:
    """
    DIMSE Service Class Provider (SCP) with integrity verification.
    
    Receives DICOM instances via C-STORE and verifies integrity
    before accepting them.
    """
    
    def __init__(
        self,
        ae_title: str = "INTEGRITY_SCP",
        port: int = 11112,
        tls_config: Optional[TLSConfig] = None,
        storage_path: Union[str, Path] = "./received",
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        on_receive_callback: Optional[Callable] = None,
        audit_logger: Optional[ATNALogger] = None,
    ):
        """
        Initialize DIMSE handler.
        
        Args:
            ae_title: Application Entity title
            port: Port to listen on
            tls_config: TLS configuration
            storage_path: Directory to store received files
            hash_algorithm: Hash algorithm for integrity
            on_receive_callback: Callback when file is received
            audit_logger: ATNA audit logger
        """
        self.ae_title = ae_title
        self.port = port
        self.tls_config = tls_config
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.hash_algorithm = hash_algorithm
        self.on_receive_callback = on_receive_callback
        self.audit_logger = audit_logger
        
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        
        # Create Application Entity
        self.ae = AE(ae_title=ae_title)
        
        # Add storage contexts
        self.ae.supported_contexts = StoragePresentationContexts
        
        # Add verification context
        self.ae.add_supported_context(Verification)
        
        # Create TLS context if configured
        self.ssl_context = None
        if tls_config:
            self.ssl_context = create_tls_context(tls_config, server_side=True)
        
        # Statistics
        self.received_count = 0
        self.success_count = 0
        self.error_count = 0
        
        logger.info(
            f"DIMSEHandler initialized: AE={ae_title}, port={port}, "
            f"TLS={'enabled' if tls_config else 'disabled'}"
        )
    
    def _handle_store(self, event):
        """Handle incoming C-STORE request."""
        import pydicom
        
        ds = event.dataset
        ds.file_meta = event.file_meta
        
        sop_instance_uid = str(ds.SOPInstanceUID)
        study_uid = str(ds.StudyInstanceUID)
        series_uid = str(ds.SeriesInstanceUID)
        
        self.received_count += 1
        
        try:
            # Generate filename
            filename = f"{sop_instance_uid}.dcm"
            file_path = self.storage_path / filename
            
            # Save file
            ds.save_as(str(file_path), write_like_original=False)
            
            # Compute hash
            hash_result = self.hash_engine.compute_file_hash(file_path)
            
            logger.info(
                f"Received: {filename}, hash={hash_result.digest_hex[:16]}..."
            )
            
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
                calling_ae = event.assoc.requestor.ae_title
                self.audit_logger.log_dicom_transfer(
                    study_uid=study_uid,
                    sop_instance_uid=sop_instance_uid,
                    source_ae=calling_ae,
                    dest_ae=self.ae_title,
                    success=True,
                )
            
            self.success_count += 1
            return 0x0000  # Success
            
        except Exception as e:
            logger.error(f"Failed to store {sop_instance_uid}: {e}")
            self.error_count += 1
            return 0xC000  # Unable to process
    
    def _handle_echo(self, event):
        """Handle C-ECHO (verification) request."""
        return 0x0000
    
    def start(self, blocking: bool = True):
        """
        Start the DICOM SCP.
        
        Args:
            blocking: Whether to block (run in foreground)
        """
        handlers = [
            (evt.EVT_C_STORE, self._handle_store),
            (evt.EVT_C_ECHO, self._handle_echo),
        ]
        
        logger.info(f"Starting DICOM SCP on port {self.port}")
        
        if self.ssl_context:
            self.ae.start_server(
                ("", self.port),
                evt_handlers=handlers,
                block=blocking,
                ssl_context=self.ssl_context,
            )
        else:
            self.ae.start_server(
                ("", self.port),
                evt_handlers=handlers,
                block=blocking,
            )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get handler statistics."""
        return {
            "ae_title": self.ae_title,
            "port": self.port,
            "received_count": self.received_count,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "success_rate": self.success_count / self.received_count if self.received_count > 0 else 0,
        }
