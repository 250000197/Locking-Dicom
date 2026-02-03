"""
REST API Module
===============

Provides REST API endpoints for DICOM integrity operations.
Built with FastAPI for high performance and OpenAPI documentation.
"""

import logging
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
from datetime import datetime

try:
    from fastapi import FastAPI, HTTPException, File, UploadFile, Query, BackgroundTasks
    from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
    from fastapi.staticfiles import StaticFiles
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel, Field
except ImportError:
    raise ImportError("FastAPI is required. Install with: pip install fastapi uvicorn")

from ..core.hash_engine import HashEngine, HashAlgorithm
from ..core.dicom_handler import DicomHandler
from ..baseline.manifest_service import ManifestService
from ..hardened.signature_verifier import SignatureVerifier
from ..audit.audit_repository import AuditRepository

logger = logging.getLogger(__name__)


# Pydantic models for API
class HashRequest(BaseModel):
    """Request to compute hash of a file."""
    file_path: str = Field(..., description="Path to DICOM file")
    algorithm: str = Field(default="SHA256", description="Hash algorithm")
    scope: str = Field(default="full", description="Hash scope: full, pixel, or whitelist")


class HashResponse(BaseModel):
    """Response with computed hash."""
    file_path: str
    algorithm: str
    digest_hex: str
    digest_base64: str
    file_size: int
    timestamp: str


class VerifyRequest(BaseModel):
    """Request to verify file integrity."""
    file_path: str = Field(..., description="Path to DICOM file")
    expected_hash: Optional[str] = Field(None, description="Expected hash value")
    manifest_id: Optional[str] = Field(None, description="Manifest ID for lookup")


class VerifyResponse(BaseModel):
    """Response with verification result."""
    file_path: str
    is_valid: bool
    computed_hash: str
    expected_hash: Optional[str]
    verification_time: str
    error: Optional[str] = None


class ManifestCreateRequest(BaseModel):
    """Request to create a manifest."""
    source_ae: str = Field(..., description="Source AE title")
    study_uid: str = Field(..., description="Study Instance UID")
    file_paths: List[str] = Field(..., description="List of file paths")


class ManifestResponse(BaseModel):
    """Response with manifest information."""
    manifest_id: str
    study_instance_uid: str
    created_at: str
    instance_count: int
    hmac_signature: str


class SignatureVerifyRequest(BaseModel):
    """Request to verify DICOM digital signature."""
    file_path: str = Field(..., description="Path to signed DICOM file")
    ca_cert_path: Optional[str] = Field(None, description="Path to CA certificate")


class SignatureVerifyResponse(BaseModel):
    """Response with signature verification result."""
    file_path: str
    is_valid: bool
    signature_count: int
    signer_info: Optional[Dict[str, Any]] = None
    timestamp: Optional[str] = None
    error: Optional[str] = None


class AuditQueryRequest(BaseModel):
    """Request to query audit logs."""
    event_type: Optional[str] = None
    study_uid: Optional[str] = None
    source_ae: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    limit: int = Field(default=100, le=1000)


class HealthResponse(BaseModel):
    """Health check response."""
    status: str
    version: str
    timestamp: str
    components: Dict[str, str]


class IntegrityAPI:
    """
    DICOM Integrity REST API.
    
    Provides endpoints for:
    - Hash computation and verification
    - Manifest management
    - Signature verification
    - Audit log access
    """
    
    def __init__(
        self,
        storage_path: Union[str, Path] = "./data",
        manifest_path: Union[str, Path] = "./manifests",
        audit_db_path: Union[str, Path] = "./audit.db",
    ):
        """
        Initialize the API.
        
        Args:
            storage_path: Path for temporary storage
            manifest_path: Path for manifest storage
            audit_db_path: Path to audit database
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.manifest_path = Path(manifest_path)
        self.manifest_path.mkdir(parents=True, exist_ok=True)
        
        # Initialize services
        self.hash_engine = HashEngine(algorithm=HashAlgorithm.SHA256)
        self.dicom_handler = DicomHandler()
        self.manifest_service = ManifestService(
            storage_path=str(self.manifest_path)
        )
        self.signature_verifier = SignatureVerifier()
        self.audit_repo = AuditRepository(db_path=str(audit_db_path))
        
        logger.info("IntegrityAPI initialized")
    
    def compute_hash(self, request: HashRequest) -> HashResponse:
        """Compute hash of a DICOM file."""
        file_path = Path(request.file_path)
        
        if not file_path.exists():
            raise HTTPException(status_code=404, detail="File not found")
        
        # Select algorithm
        try:
            algorithm = HashAlgorithm[request.algorithm.upper()]
        except KeyError:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid algorithm: {request.algorithm}"
            )
        
        engine = HashEngine(algorithm=algorithm)
        
        # Compute hash based on scope
        if request.scope == "full":
            result = engine.compute_file_hash(file_path)
        elif request.scope == "pixel":
            result = self.dicom_handler.compute_pixel_data_hash(file_path, engine)
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid scope: {request.scope}"
            )
        
        return HashResponse(
            file_path=str(file_path),
            algorithm=result.algorithm,
            digest_hex=result.digest_hex,
            digest_base64=result.digest_base64,
            file_size=result.file_size,
            timestamp=result.timestamp.isoformat(),
        )
    
    def verify_hash(self, request: VerifyRequest) -> VerifyResponse:
        """Verify hash of a DICOM file."""
        file_path = Path(request.file_path)
        
        if not file_path.exists():
            raise HTTPException(status_code=404, detail="File not found")
        
        # Compute current hash
        result = self.hash_engine.compute_file_hash(file_path)
        computed_hash = result.digest_hex
        
        # Get expected hash
        expected_hash = request.expected_hash
        
        if request.manifest_id and not expected_hash:
            # Look up in manifest
            manifest = self.manifest_service.load_manifest(request.manifest_id)
            if manifest:
                # Find instance entry
                for series in manifest.series_manifests:
                    for entry in series.instances:
                        if entry.file_path == str(file_path):
                            expected_hash = entry.file_hash
                            break
        
        is_valid = False
        if expected_hash:
            is_valid = computed_hash.lower() == expected_hash.lower()
        
        return VerifyResponse(
            file_path=str(file_path),
            is_valid=is_valid,
            computed_hash=computed_hash,
            expected_hash=expected_hash,
            verification_time=datetime.utcnow().isoformat(),
        )
    
    def create_manifest(self, request: ManifestCreateRequest) -> ManifestResponse:
        """Create a new integrity manifest."""
        # Verify files exist
        for fp in request.file_paths:
            if not Path(fp).exists():
                raise HTTPException(
                    status_code=404,
                    detail=f"File not found: {fp}"
                )
        
        # Create manifest
        manifest = self.manifest_service.create_manifest(
            source_ae=request.source_ae,
            file_paths=request.file_paths,
        )
        
        # Save manifest
        manifest_path = self.manifest_service.save_manifest(manifest)
        
        return ManifestResponse(
            manifest_id=manifest.manifest_id,
            study_instance_uid=manifest.study_instance_uid,
            created_at=manifest.created_at.isoformat(),
            instance_count=sum(len(s.instances) for s in manifest.series_manifests),
            hmac_signature=manifest.hmac_signature or "",
        )
    
    def verify_signature(self, request: SignatureVerifyRequest) -> SignatureVerifyResponse:
        """Verify DICOM digital signature."""
        file_path = Path(request.file_path)
        
        if not file_path.exists():
            raise HTTPException(status_code=404, detail="File not found")
        
        try:
            result = self.signature_verifier.verify_file(file_path)
            
            return SignatureVerifyResponse(
                file_path=str(file_path),
                is_valid=result.is_valid,
                signature_count=result.signature_count,
                signer_info=result.signer_info,
                timestamp=result.signature_datetime.isoformat() if result.signature_datetime else None,
                error=result.error,
            )
        except Exception as e:
            return SignatureVerifyResponse(
                file_path=str(file_path),
                is_valid=False,
                signature_count=0,
                error=str(e),
            )
    
    def query_audit_logs(self, request: AuditQueryRequest) -> List[Dict]:
        """Query audit logs."""
        from ..audit.audit_repository import AuditQuery
        
        query = AuditQuery(
            event_type=request.event_type,
            study_uid=request.study_uid,
            source_ae=request.source_ae,
            start_time=datetime.fromisoformat(request.start_time) if request.start_time else None,
            end_time=datetime.fromisoformat(request.end_time) if request.end_time else None,
            limit=request.limit,
        )
        
        events = self.audit_repo.query_events(query)
        
        return [
            {
                "event_id": e.event_id,
                "event_type": e.event_type.value,
                "timestamp": e.timestamp.isoformat(),
                "outcome": e.outcome,
                "study_uid": next((p.uid for p in e.participant_objects if "study" in p.type_code.lower()), None),
            }
            for e in events
        ]
    
    def get_health(self) -> HealthResponse:
        """Get service health status."""
        components = {
            "hash_engine": "healthy",
            "manifest_service": "healthy",
            "signature_verifier": "healthy",
            "audit_repository": "healthy",
        }
        
        # Check audit repo
        try:
            self.audit_repo.get_statistics()
        except Exception:
            components["audit_repository"] = "unhealthy"
        
        overall = "healthy" if all(v == "healthy" for v in components.values()) else "degraded"
        
        return HealthResponse(
            status=overall,
            version="1.0.0",
            timestamp=datetime.utcnow().isoformat(),
            components=components,
        )


def create_app(
    storage_path: str = "./data",
    manifest_path: str = "./manifests",
    audit_db_path: str = "./audit.db",
) -> FastAPI:
    """
    Create FastAPI application.
    
    Args:
        storage_path: Path for temporary storage
        manifest_path: Path for manifest storage
        audit_db_path: Path to audit database
        
    Returns:
        FastAPI application instance
    """
    app = FastAPI(
        title="DICOM Integrity API",
        description="REST API for DICOM integrity verification and provenance tracking",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )
    
    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Initialize API handler
    api = IntegrityAPI(
        storage_path=storage_path,
        manifest_path=manifest_path,
        audit_db_path=audit_db_path,
    )
    
    # Serve main UI
    @app.get("/", response_class=HTMLResponse, tags=["UI"])
    async def serve_ui():
        """Serve the main UI."""
        static_path = Path(__file__).parent.parent.parent / "static" / "index.html"
        if static_path.exists():
            return HTMLResponse(content=static_path.read_text(encoding='utf-8'), status_code=200)
        return HTMLResponse(content="<h1>UI not found. Go to /docs for API.</h1>", status_code=404)
    
    # Health endpoint
    @app.get("/health", response_model=HealthResponse, tags=["System"])
    async def health():
        """Check service health."""
        return api.get_health()
    
    # Hash endpoints
    @app.post("/hash", response_model=HashResponse, tags=["Integrity"])
    async def compute_hash(request: HashRequest):
        """Compute hash of a DICOM file."""
        return api.compute_hash(request)
    
    @app.post("/verify", response_model=VerifyResponse, tags=["Integrity"])
    async def verify_hash(request: VerifyRequest):
        """Verify hash of a DICOM file."""
        return api.verify_hash(request)
    
    # Manifest endpoints
    @app.post("/manifests", response_model=ManifestResponse, tags=["Manifests"])
    async def create_manifest(request: ManifestCreateRequest):
        """Create a new integrity manifest."""
        return api.create_manifest(request)
    
    @app.get("/manifests/{manifest_id}", tags=["Manifests"])
    async def get_manifest(manifest_id: str):
        """Get manifest by ID."""
        manifest = api.manifest_service.load_manifest(manifest_id)
        if not manifest:
            raise HTTPException(status_code=404, detail="Manifest not found")
        return manifest
    
    # Signature endpoints
    @app.post("/signatures/verify", response_model=SignatureVerifyResponse, tags=["Signatures"])
    async def verify_signature(request: SignatureVerifyRequest):
        """Verify DICOM digital signature."""
        return api.verify_signature(request)
    
    # Audit endpoints
    @app.post("/audit/query", tags=["Audit"])
    async def query_audit(request: AuditQueryRequest):
        """Query audit logs."""
        return api.query_audit_logs(request)
    
    @app.get("/audit/statistics", tags=["Audit"])
    async def audit_statistics():
        """Get audit statistics."""
        return api.audit_repo.get_statistics()
    
    # File upload endpoint
    @app.post("/upload", tags=["Files"])
    async def upload_file(
        file: UploadFile = File(...),
        compute_hash: bool = Query(True, description="Compute hash after upload"),
    ):
        """Upload a DICOM file."""
        # Save file
        file_path = api.storage_path / file.filename
        
        with open(file_path, "wb") as f:
            content = await file.read()
            f.write(content)
        
        result = {"file_path": str(file_path), "size": len(content)}
        
        if compute_hash:
            hash_result = api.hash_engine.compute_file_hash(file_path)
            result["hash"] = hash_result.digest_hex
            result["algorithm"] = hash_result.algorithm
        
        return result
    
    logger.info("FastAPI application created")
    
    return app


# Main entry point
if __name__ == "__main__":
    import uvicorn
    
    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=8000)
