"""
Sender Integrity Agent
======================

The Sender Integrity Agent runs on the sending side (modality, gateway)
and computes cryptographic hashes for DICOM instances before transfer.

Flow:
1. Receive DICOM file (from modality or gateway)
2. Extract metadata and compute hash
3. Store hash in manifest (local + WORM)
4. Forward DICOM file for C-STORE or STOW-RS

References:
- DICOM PS3.15 Secure Transport Profiles
- IHE ATNA Profile
"""

import logging
import asyncio
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
from dataclasses import dataclass
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from ..core.hash_engine import HashEngine, HashAlgorithm, HashScope
from ..core.dicom_handler import DicomHandler, DicomIntegrityInfo
from ..core.scope_selector import ScopeSelector, IntegrityScope
from .manifest_service import ManifestService, Manifest, InstanceEntry

logger = logging.getLogger(__name__)


@dataclass
class ProcessingResult:
    """Result of processing a single DICOM instance."""
    sop_instance_uid: str
    study_instance_uid: str
    series_instance_uid: str
    file_path: str
    file_hash: str
    pixel_hash: Optional[str]
    hash_algorithm: str
    scope: str
    file_size: int
    success: bool
    error: Optional[str] = None
    processing_time_ms: float = 0
    
    def to_dict(self) -> dict:
        return {
            "sop_instance_uid": self.sop_instance_uid,
            "study_instance_uid": self.study_instance_uid,
            "series_instance_uid": self.series_instance_uid,
            "file_path": self.file_path,
            "file_hash": self.file_hash,
            "pixel_hash": self.pixel_hash,
            "hash_algorithm": self.hash_algorithm,
            "scope": self.scope,
            "file_size": self.file_size,
            "success": self.success,
            "error": self.error,
            "processing_time_ms": self.processing_time_ms,
        }


@dataclass
class BatchResult:
    """Result of processing a batch of DICOM instances."""
    study_instance_uid: str
    total_instances: int
    successful: int
    failed: int
    results: List[ProcessingResult]
    manifest_path: Optional[str]
    total_time_ms: float
    
    @property
    def success_rate(self) -> float:
        if self.total_instances == 0:
            return 0.0
        return self.successful / self.total_instances
    
    def to_dict(self) -> dict:
        return {
            "study_instance_uid": self.study_instance_uid,
            "total_instances": self.total_instances,
            "successful": self.successful,
            "failed": self.failed,
            "success_rate": f"{self.success_rate:.2%}",
            "manifest_path": self.manifest_path,
            "total_time_ms": self.total_time_ms,
            "results": [r.to_dict() for r in self.results],
        }


class SenderIntegrityAgent:
    """
    Sender-side integrity agent for DICOM instances.
    
    Computes cryptographic hashes and stores them in manifests
    before DICOM instances are transferred to receivers.
    
    Features:
    - Configurable hash algorithms (SHA-256, SHA-512, SHA3)
    - Configurable scope (full-file, pixel-data-only, whitelist)
    - Batch processing with parallel workers
    - WORM storage integration
    - Audit event emission
    """
    
    def __init__(
        self,
        manifest_service: ManifestService,
        hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        scope: IntegrityScope = IntegrityScope.FULL_FILE,
        parallel_workers: int = 4,
        audit_logger = None,
    ):
        """
        Initialize sender integrity agent.
        
        Args:
            manifest_service: Service for manifest storage
            hash_algorithm: Hash algorithm to use
            scope: Integrity scope
            parallel_workers: Number of parallel processing workers
            audit_logger: ATNA audit logger (optional)
        """
        self.manifest_service = manifest_service
        self.hash_algorithm = hash_algorithm
        self.scope = scope
        self.parallel_workers = parallel_workers
        self.audit_logger = audit_logger
        
        self.dicom_handler = DicomHandler(hash_algorithm=hash_algorithm)
        self.scope_selector = ScopeSelector(
            scope=scope,
            hash_algorithm=hash_algorithm,
        )
        
        self._executor = ThreadPoolExecutor(max_workers=parallel_workers)
        
        logger.info(
            f"SenderIntegrityAgent initialized: "
            f"algo={hash_algorithm.value}, scope={scope.value}, "
            f"workers={parallel_workers}"
        )
    
    def process_instance(
        self,
        file_path: Union[str, Path],
        compute_pixel_hash: bool = True,
    ) -> ProcessingResult:
        """
        Process a single DICOM instance.
        
        Args:
            file_path: Path to DICOM file
            compute_pixel_hash: Whether to also compute pixel data hash
            
        Returns:
            ProcessingResult with hash information
        """
        file_path = Path(file_path)
        start_time = datetime.utcnow()
        
        try:
            logger.debug(f"Processing instance: {file_path}")
            
            # Get complete integrity info
            info = self.dicom_handler.get_integrity_info(
                file_path,
                compute_file_hash=True,
                compute_pixel_hash=compute_pixel_hash,
            )
            
            # Calculate processing time
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            result = ProcessingResult(
                sop_instance_uid=info.metadata.sop_instance_uid,
                study_instance_uid=info.metadata.study_instance_uid,
                series_instance_uid=info.metadata.series_instance_uid,
                file_path=str(file_path),
                file_hash=info.file_hash.digest_hex if info.file_hash else "",
                pixel_hash=info.pixel_hash.digest_hex if info.pixel_hash else None,
                hash_algorithm=self.hash_algorithm.value,
                scope=self.scope.value,
                file_size=info.file_size or 0,
                success=True,
                processing_time_ms=elapsed,
            )
            
            logger.info(
                f"Processed {file_path.name}: "
                f"SOP={info.metadata.sop_instance_uid[:20]}..., "
                f"hash={result.file_hash[:16]}..."
            )
            
            return result
            
        except Exception as e:
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            logger.error(f"Failed to process {file_path}: {e}")
            
            return ProcessingResult(
                sop_instance_uid="",
                study_instance_uid="",
                series_instance_uid="",
                file_path=str(file_path),
                file_hash="",
                pixel_hash=None,
                hash_algorithm=self.hash_algorithm.value,
                scope=self.scope.value,
                file_size=0,
                success=False,
                error=str(e),
                processing_time_ms=elapsed,
            )
    
    def process_directory(
        self,
        directory: Union[str, Path],
        recursive: bool = True,
        file_pattern: str = "*.dcm",
        save_manifest: bool = True,
    ) -> Dict[str, BatchResult]:
        """
        Process all DICOM files in a directory.
        
        Args:
            directory: Directory containing DICOM files
            recursive: Whether to scan subdirectories
            file_pattern: Glob pattern for DICOM files
            save_manifest: Whether to save manifest after processing
            
        Returns:
            Dictionary mapping study UID to BatchResult
        """
        directory = Path(directory)
        start_time = datetime.utcnow()
        
        logger.info(f"Processing directory: {directory}")
        
        # Find all DICOM files
        pattern = f"**/{file_pattern}" if recursive else file_pattern
        dicom_files = list(directory.glob(pattern))
        
        logger.info(f"Found {len(dicom_files)} DICOM files")
        
        # Process files in parallel
        results: List[ProcessingResult] = []
        with ThreadPoolExecutor(max_workers=self.parallel_workers) as executor:
            results = list(executor.map(self.process_instance, dicom_files))
        
        # Group results by study
        study_results: Dict[str, List[ProcessingResult]] = {}
        for result in results:
            if result.study_instance_uid:
                if result.study_instance_uid not in study_results:
                    study_results[result.study_instance_uid] = []
                study_results[result.study_instance_uid].append(result)
        
        # Create batch results and manifests
        batch_results: Dict[str, BatchResult] = {}
        
        for study_uid, study_items in study_results.items():
            # Create manifest for this study
            manifest = self.manifest_service.create_manifest(study_uid)
            
            # Add instances to manifest
            for result in study_items:
                if result.success:
                    self.manifest_service.add_instance(
                        manifest=manifest,
                        series_uid=result.series_instance_uid,
                        sop_instance_uid=result.sop_instance_uid,
                        digest_hex=result.file_hash,
                        hash_algo=result.hash_algorithm,
                        scope=result.scope,
                        file_size=result.file_size,
                        pixel_digest_hex=result.pixel_hash,
                    )
            
            # Save manifest
            manifest_path = None
            if save_manifest:
                manifest_path = str(self.manifest_service.save_manifest(manifest))
            
            # Create batch result
            successful = sum(1 for r in study_items if r.success)
            elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            batch_results[study_uid] = BatchResult(
                study_instance_uid=study_uid,
                total_instances=len(study_items),
                successful=successful,
                failed=len(study_items) - successful,
                results=study_items,
                manifest_path=manifest_path,
                total_time_ms=elapsed,
            )
            
            logger.info(
                f"Study {study_uid[:20]}...: "
                f"{successful}/{len(study_items)} instances processed, "
                f"manifest: {manifest_path}"
            )
        
        # Emit audit event
        if self.audit_logger:
            self.audit_logger.log_integrity_operation(
                operation="SENDER_BATCH_PROCESS",
                study_count=len(batch_results),
                instance_count=len(results),
                success=all(r.success for r in results),
            )
        
        return batch_results
    
    async def process_instance_async(
        self,
        file_path: Union[str, Path],
        compute_pixel_hash: bool = True,
    ) -> ProcessingResult:
        """
        Process a single DICOM instance asynchronously.
        
        Args:
            file_path: Path to DICOM file
            compute_pixel_hash: Whether to also compute pixel data hash
            
        Returns:
            ProcessingResult with hash information
        """
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self._executor,
            self.process_instance,
            file_path,
            compute_pixel_hash,
        )
    
    async def process_study_async(
        self,
        file_paths: List[Union[str, Path]],
        study_uid: str,
        save_manifest: bool = True,
    ) -> BatchResult:
        """
        Process a complete study asynchronously.
        
        Args:
            file_paths: List of DICOM file paths
            study_uid: Study Instance UID
            save_manifest: Whether to save manifest
            
        Returns:
            BatchResult with processing results
        """
        start_time = datetime.utcnow()
        
        # Process all instances concurrently
        tasks = [self.process_instance_async(fp) for fp in file_paths]
        results = await asyncio.gather(*tasks)
        
        # Create manifest
        manifest = self.manifest_service.create_manifest(study_uid)
        
        for result in results:
            if result.success:
                self.manifest_service.add_instance(
                    manifest=manifest,
                    series_uid=result.series_instance_uid,
                    sop_instance_uid=result.sop_instance_uid,
                    digest_hex=result.file_hash,
                    hash_algo=result.hash_algorithm,
                    scope=result.scope,
                    file_size=result.file_size,
                    pixel_digest_hex=result.pixel_hash,
                )
        
        manifest_path = None
        if save_manifest:
            manifest_path = str(self.manifest_service.save_manifest(manifest))
        
        successful = sum(1 for r in results if r.success)
        elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        return BatchResult(
            study_instance_uid=study_uid,
            total_instances=len(results),
            successful=successful,
            failed=len(results) - successful,
            results=list(results),
            manifest_path=manifest_path,
            total_time_ms=elapsed,
        )
    
    def get_instance_hash(
        self,
        file_path: Union[str, Path],
    ) -> str:
        """
        Quick method to compute hash for a single file.
        
        Args:
            file_path: Path to DICOM file
            
        Returns:
            Hash digest hex string
        """
        result = self.process_instance(file_path, compute_pixel_hash=False)
        return result.file_hash
    
    def shutdown(self):
        """Shutdown the executor."""
        self._executor.shutdown(wait=True)
        logger.info("SenderIntegrityAgent shutdown complete")


# CLI interface
if __name__ == "__main__":
    import argparse
    import json
    
    parser = argparse.ArgumentParser(
        description="DICOM Sender Integrity Agent"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Input directory containing DICOM files",
    )
    parser.add_argument(
        "--manifest-dir", "-m",
        default="./manifests",
        help="Directory for manifest storage",
    )
    parser.add_argument(
        "--algorithm", "-a",
        default="SHA-256",
        choices=["SHA-256", "SHA-512", "SHA3-256"],
        help="Hash algorithm to use",
    )
    parser.add_argument(
        "--scope", "-s",
        default="full-file",
        choices=["full-file", "pixel-data-only", "clinical-essential"],
        help="Integrity scope",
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
    
    algo_map = {
        "SHA-256": HashAlgorithm.SHA256,
        "SHA-512": HashAlgorithm.SHA512,
        "SHA3-256": HashAlgorithm.SHA3_256,
    }
    
    scope_map = {
        "full-file": IntegrityScope.FULL_FILE,
        "pixel-data-only": IntegrityScope.PIXEL_DATA_ONLY,
        "clinical-essential": IntegrityScope.CLINICAL_ESSENTIAL,
    }
    
    agent = SenderIntegrityAgent(
        manifest_service=manifest_service,
        hash_algorithm=algo_map[args.algorithm],
        scope=scope_map[args.scope],
        parallel_workers=args.workers,
    )
    
    # Process directory
    results = agent.process_directory(
        directory=args.input,
        recursive=args.recursive,
    )
    
    # Output results
    output_data = {
        study_uid: result.to_dict()
        for study_uid, result in results.items()
    }
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(output_data, f, indent=2)
        print(f"Results written to: {args.output}")
    else:
        print(json.dumps(output_data, indent=2))
    
    # Cleanup
    agent.shutdown()
