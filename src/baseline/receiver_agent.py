"""
Receiver Integrity Agent
========================

The Receiver Integrity Agent runs on the receiving side (PACS, VNA, viewer)
and verifies cryptographic hashes for DICOM instances after transfer.

Flow:
1. Receive DICOM file (via C-STORE or WADO-RS)
2. Recompute hash from received file
3. Compare against manifest hash
4. Verdict: Accept, Quarantine, or Alert

References:
- DICOM PS3.15 Secure Transport Profiles
- IHE ATNA Profile
"""

import logging
import asyncio
from pathlib import Path
from typing import Optional, List, Dict, Any, Union, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from enum import Enum
import shutil

from ..core.hash_engine import HashEngine, HashAlgorithm
from ..core.dicom_handler import DicomHandler
from .manifest_service import ManifestService

logger = logging.getLogger(__name__)


class VerificationVerdict(Enum):
    """Verification result verdict."""
    VERIFIED = "verified"
    MISMATCH = "mismatch"
    NO_MANIFEST = "no_manifest"
    NO_HASH = "no_hash"
    ERROR = "error"


@dataclass
class VerificationResult:
    """Result of verifying a single DICOM instance."""
    sop_instance_uid: str
    study_instance_uid: str
    series_instance_uid: str
    file_path: str
    verdict: VerificationVerdict
    expected_hash: Optional[str]
    computed_hash: Optional[str]
    hash_algorithm: str
    scope: str
    match: bool
    error: Optional[str] = None
    verification_time_ms: float = 0
    pixel_hash_match: Optional[bool] = None
    
    def to_dict(self) -> dict:
        return {
            "sop_instance_uid": self.sop_instance_uid,
            "study_instance_uid": self.study_instance_uid,
            "series_instance_uid": self.series_instance_uid,
            "file_path": self.file_path,
            "verdict": self.verdict.value,
            "expected_hash": self.expected_hash[:16] + "..." if self.expected_hash else None,
            "computed_hash": self.computed_hash[:16] + "..." if self.computed_hash else None,
            "hash_algorithm": self.hash_algorithm,
            "scope": self.scope,
            "match": self.match,
            "error": self.error,
            "verification_time_ms": self.verification_time_ms,
            "pixel_hash_match": self.pixel_hash_match,
        }


@dataclass
class BatchVerificationResult:
    """Result of verifying a batch of DICOM instances."""
    study_instance_uid: str
    total_instances: int
    verified: int
    mismatched: int
    errors: int
    results: List[VerificationResult]
    quarantined_files: List[str] = field(default_factory=list)
    total_time_ms: float = 0
    
    @property
    def all_verified(self) -> bool:
        return self.mismatched == 0 and self.errors == 0
    
    @property
    def verification_rate(self) -> float:
        if self.total_instances == 0:
            return 0.0
        return self.verified / self.total_instances
    
    def to_dict(self) -> dict:
        return {
            "study_instance_uid": self.study_instance_uid,
            "total_instances": self.total_instances,
            "verified": self.verified,
            "mismatched": self.mismatched,
            "errors": self.errors,
            "verification_rate": f"{self.verification_rate:.2%}",
            "all_verified": self.all_verified,
            "quarantined_files": self.quarantined_files,
            "total_time_ms": self.total_time_ms,
            "results": [r.to_dict() for r in self.results],
        }


class ReceiverIntegrityAgent:
    """
    Receiver-side integrity agent for DICOM instances.
    
    Verifies cryptographic hashes of received DICOM instances
    against stored manifests.
    
    Features:
    - Hash verification against manifests
    - Quarantine mode for mismatched files
    - Alerting on integrity violations
    - Batch verification with parallel workers
    - Audit event emission
    """
    
    def __init__(
        self,
        manifest_service: ManifestService,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        quarantine_on_mismatch: bool = True,
        quarantine_path: Optional[Union[str, Path]] = None,
        alert_on_mismatch: bool = True,
        parallel_workers: int = 4,
        audit_logger = None,
        alert_handler = None,
    ):
        """
        Initialize receiver integrity agent.
        
        Args:
            manifest_service: Service for manifest retrieval
            hash_algorithm: Hash algorithm to use
            quarantine_on_mismatch: Move mismatched files to quarantine
            quarantine_path: Directory for quarantined files
            alert_on_mismatch: Send alert on mismatch
            parallel_workers: Number of parallel workers
            audit_logger: ATNA audit logger (optional)
            alert_handler: Alert handler (optional)
        """
        self.manifest_service = manifest_service
        self.hash_algorithm = hash_algorithm
        self.quarantine_on_mismatch = quarantine_on_mismatch
        self.quarantine_path = Path(quarantine_path) if quarantine_path else Path("./quarantine")
        self.alert_on_mismatch = alert_on_mismatch
        self.parallel_workers = parallel_workers
        self.audit_logger = audit_logger
        self.alert_handler = alert_handler
        
        self.hash_engine = HashEngine(algorithm=hash_algorithm)
        self.dicom_handler = DicomHandler(hash_algorithm=hash_algorithm)
        
        # Create quarantine directory
        if self.quarantine_on_mismatch:
            self.quarantine_path.mkdir(parents=True, exist_ok=True)
        
        self._executor = ThreadPoolExecutor(max_workers=parallel_workers)
        
        logger.info(
            f"ReceiverIntegrityAgent initialized: "
            f"algo={hash_algorithm.value}, "
            f"quarantine={quarantine_on_mismatch}, "
            f"workers={parallel_workers}"
        )
    
    def verify_instance(
        self,
        file_path: Union[str, Path],
        study_uid: Optional[str] = None,
        series_uid: Optional[str] = None,
        verify_pixel_hash: bool = False,
    ) -> VerificationResult:
        """
        Verify a single DICOM instance against manifest.
        
        Args:
            file_path: Path to DICOM file
            study_uid: Study Instance UID (extracted from file if not provided)
            series_uid: Series Instance UID (optional, speeds up lookup)
            verify_pixel_hash: Whether to also verify pixel data hash
            
        Returns:
            VerificationResult with verdict
        """
        file_path = Path(file_path)
        start_time = datetime.utcnow()
        
        try:
            logger.debug(f"Verifying instance: {file_path}")
            
            # Get integrity info from file
            info = self.dicom_handler.get_integrity_info(
                file_path,
                compute_file_hash=True,
                compute_pixel_hash=verify_pixel_hash,
            )
            
            # Use extracted UIDs if not provided
            actual_study_uid = study_uid or info.metadata.study_instance_uid
            actual_series_uid = series_uid or info.metadata.series_instance_uid
            sop_instance_uid = info.metadata.sop_instance_uid
            
            # Load manifest
            manifest = self.manifest_service.load_manifest(actual_study_uid)
            
            if not manifest:
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                logger.warning(f"No manifest found for study: {actual_study_uid}")
                
                return VerificationResult(
                    sop_instance_uid=sop_instance_uid,
                    study_instance_uid=actual_study_uid,
                    series_instance_uid=actual_series_uid,
                    file_path=str(file_path),
                    verdict=VerificationVerdict.NO_MANIFEST,
                    expected_hash=None,
                    computed_hash=info.file_hash.digest_hex if info.file_hash else None,
                    hash_algorithm=self.hash_algorithm.value,
                    scope="full-file",
                    match=False,
                    verification_time_ms=elapsed,
                )
            
            # Get expected hash from manifest
            instance_entry = manifest.get_instance(sop_instance_uid, actual_series_uid)
            
            if not instance_entry:
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                logger.warning(f"No hash in manifest for instance: {sop_instance_uid}")
                
                return VerificationResult(
                    sop_instance_uid=sop_instance_uid,
                    study_instance_uid=actual_study_uid,
                    series_instance_uid=actual_series_uid,
                    file_path=str(file_path),
                    verdict=VerificationVerdict.NO_HASH,
                    expected_hash=None,
                    computed_hash=info.file_hash.digest_hex if info.file_hash else None,
                    hash_algorithm=self.hash_algorithm.value,
                    scope="full-file",
                    match=False,
                    verification_time_ms=elapsed,
                )
            
            # Compare hashes
            expected_hash = instance_entry.digest_hex
            computed_hash = info.file_hash.digest_hex if info.file_hash else ""
            
            match = expected_hash.lower() == computed_hash.lower()
            
            # Verify pixel hash if requested
            pixel_match = None
            if verify_pixel_hash and instance_entry.pixel_digest_hex and info.pixel_hash:
                pixel_match = (
                    instance_entry.pixel_digest_hex.lower() == 
                    info.pixel_hash.digest_hex.lower()
                )
            
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            if match:
                verdict = VerificationVerdict.VERIFIED
                logger.info(f"Verified: {file_path.name} (SOP: {sop_instance_uid[:20]}...)")
            else:
                verdict = VerificationVerdict.MISMATCH
                logger.warning(
                    f"MISMATCH: {file_path.name} - "
                    f"expected {expected_hash[:16]}..., got {computed_hash[:16]}..."
                )
                
                # Handle mismatch
                self._handle_mismatch(file_path, sop_instance_uid, expected_hash, computed_hash)
            
            return VerificationResult(
                sop_instance_uid=sop_instance_uid,
                study_instance_uid=actual_study_uid,
                series_instance_uid=actual_series_uid,
                file_path=str(file_path),
                verdict=verdict,
                expected_hash=expected_hash,
                computed_hash=computed_hash,
                hash_algorithm=instance_entry.hash_algo,
                scope=instance_entry.scope,
                match=match,
                verification_time_ms=elapsed,
                pixel_hash_match=pixel_match,
            )
            
        except Exception as e:
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            logger.error(f"Verification error for {file_path}: {e}")
            
            return VerificationResult(
                sop_instance_uid="",
                study_instance_uid=study_uid or "",
                series_instance_uid=series_uid or "",
                file_path=str(file_path),
                verdict=VerificationVerdict.ERROR,
                expected_hash=None,
                computed_hash=None,
                hash_algorithm=self.hash_algorithm.value,
                scope="full-file",
                match=False,
                error=str(e),
                verification_time_ms=elapsed,
            )
    
    def _handle_mismatch(
        self,
        file_path: Path,
        sop_instance_uid: str,
        expected_hash: str,
        computed_hash: str,
    ):
        """Handle a hash mismatch (quarantine and/or alert)."""
        # Quarantine file
        if self.quarantine_on_mismatch:
            try:
                quarantine_file = self.quarantine_path / f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{file_path.name}"
                shutil.copy2(file_path, quarantine_file)
                logger.info(f"Quarantined file: {quarantine_file}")
            except Exception as e:
                logger.error(f"Failed to quarantine {file_path}: {e}")
        
        # Send alert
        if self.alert_on_mismatch and self.alert_handler:
            try:
                self.alert_handler.send_integrity_alert(
                    sop_instance_uid=sop_instance_uid,
                    file_path=str(file_path),
                    expected_hash=expected_hash,
                    computed_hash=computed_hash,
                    severity="HIGH",
                )
            except Exception as e:
                logger.error(f"Failed to send alert: {e}")
        
        # Emit audit event
        if self.audit_logger:
            self.audit_logger.log_integrity_violation(
                sop_instance_uid=sop_instance_uid,
                file_path=str(file_path),
                expected_hash=expected_hash,
                computed_hash=computed_hash,
            )
    
    def verify_directory(
        self,
        directory: Union[str, Path],
        study_uid: Optional[str] = None,
        recursive: bool = True,
        file_pattern: str = "*.dcm",
    ) -> Dict[str, BatchVerificationResult]:
        """
        Verify all DICOM files in a directory.
        
        Args:
            directory: Directory containing DICOM files
            study_uid: Study UID (extracted from files if not provided)
            recursive: Whether to scan subdirectories
            file_pattern: Glob pattern for DICOM files
            
        Returns:
            Dictionary mapping study UID to BatchVerificationResult
        """
        directory = Path(directory)
        start_time = datetime.utcnow()
        
        logger.info(f"Verifying directory: {directory}")
        
        # Find all DICOM files
        pattern = f"**/{file_pattern}" if recursive else file_pattern
        dicom_files = list(directory.glob(pattern))
        
        logger.info(f"Found {len(dicom_files)} DICOM files to verify")
        
        # Verify files in parallel
        results: List[VerificationResult] = []
        with ThreadPoolExecutor(max_workers=self.parallel_workers) as executor:
            results = list(executor.map(
                lambda f: self.verify_instance(f, study_uid=study_uid),
                dicom_files
            ))
        
        # Group results by study
        study_results: Dict[str, List[VerificationResult]] = {}
        for result in results:
            if result.study_instance_uid:
                if result.study_instance_uid not in study_results:
                    study_results[result.study_instance_uid] = []
                study_results[result.study_instance_uid].append(result)
        
        # Create batch results
        batch_results: Dict[str, BatchVerificationResult] = {}
        
        for uid, items in study_results.items():
            verified = sum(1 for r in items if r.verdict == VerificationVerdict.VERIFIED)
            mismatched = sum(1 for r in items if r.verdict == VerificationVerdict.MISMATCH)
            errors = sum(1 for r in items if r.verdict == VerificationVerdict.ERROR)
            
            quarantined = [
                r.file_path for r in items 
                if r.verdict == VerificationVerdict.MISMATCH
            ]
            
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            batch_results[uid] = BatchVerificationResult(
                study_instance_uid=uid,
                total_instances=len(items),
                verified=verified,
                mismatched=mismatched,
                errors=errors,
                results=items,
                quarantined_files=quarantined,
                total_time_ms=elapsed,
            )
            
            logger.info(
                f"Study {uid[:20]}...: "
                f"verified={verified}, mismatched={mismatched}, errors={errors}"
            )
        
        # Emit audit event
        if self.audit_logger:
            all_verified = all(br.all_verified for br in batch_results.values())
            self.audit_logger.log_integrity_operation(
                operation="RECEIVER_BATCH_VERIFY",
                study_count=len(batch_results),
                instance_count=len(results),
                success=all_verified,
            )
        
        return batch_results
    
    async def verify_instance_async(
        self,
        file_path: Union[str, Path],
        study_uid: Optional[str] = None,
    ) -> VerificationResult:
        """Verify a single instance asynchronously."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self._executor,
            self.verify_instance,
            file_path,
            study_uid,
        )
    
    def get_quarantined_files(self) -> List[Path]:
        """Get list of quarantined files."""
        return list(self.quarantine_path.glob("*"))
    
    def clear_quarantine(self) -> int:
        """
        Clear all files from quarantine.
        
        Returns:
            Number of files removed
        """
        files = self.get_quarantined_files()
        for f in files:
            f.unlink()
        logger.info(f"Cleared {len(files)} files from quarantine")
        return len(files)
    
    def shutdown(self):
        """Shutdown the executor."""
        self._executor.shutdown(wait=True)
        logger.info("ReceiverIntegrityAgent shutdown complete")


# CLI interface
if __name__ == "__main__":
    import argparse
    import json
    
    parser = argparse.ArgumentParser(
        description="DICOM Receiver Integrity Agent"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Input directory containing DICOM files to verify",
    )
    parser.add_argument(
        "--manifest-dir", "-m",
        default="./manifests",
        help="Directory containing manifests",
    )
    parser.add_argument(
        "--study-uid", "-s",
        help="Study Instance UID (extracted from files if not provided)",
    )
    parser.add_argument(
        "--quarantine-dir", "-q",
        default="./quarantine",
        help="Directory for quarantined files",
    )
    parser.add_argument(
        "--no-quarantine",
        action="store_true",
        help="Don't quarantine mismatched files",
    )
    parser.add_argument(
        "--recursive", "-r",
        action="store_true",
        help="Scan subdirectories recursively",
    )
    parser.add_argument(
        "--workers", "-w",
        type=int,
        default=4,
        help="Number of parallel workers",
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
    
    # Initialize services
    manifest_service = ManifestService(storage_path=args.manifest_dir)
    
    agent = ReceiverIntegrityAgent(
        manifest_service=manifest_service,
        quarantine_on_mismatch=not args.no_quarantine,
        quarantine_path=args.quarantine_dir,
        parallel_workers=args.workers,
    )
    
    # Verify directory
    results = agent.verify_directory(
        directory=args.input,
        study_uid=args.study_uid,
        recursive=args.recursive,
    )
    
    # Output results
    output_data = {
        study_uid: result.to_dict()
        for study_uid, result in results.items()
    }
    
    # Print summary
    total_verified = sum(r.verified for r in results.values())
    total_mismatched = sum(r.mismatched for r in results.values())
    total_errors = sum(r.errors for r in results.values())
    
    print("\n" + "="*50)
    print("VERIFICATION SUMMARY")
    print("="*50)
    print(f"Total Studies: {len(results)}")
    print(f"Total Instances: {sum(r.total_instances for r in results.values())}")
    print(f"Verified: {total_verified}")
    print(f"Mismatched: {total_mismatched}")
    print(f"Errors: {total_errors}")
    print("="*50)
    
    if total_mismatched > 0:
        print("\n⚠️  INTEGRITY VIOLATIONS DETECTED!")
        print("Check quarantine directory for affected files.")
    else:
        print("\n✅ All files verified successfully!")
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(output_data, f, indent=2)
        print(f"\nResults written to: {args.output}")
    
    # Cleanup
    agent.shutdown()
