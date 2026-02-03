"""
DICOM Integrity and Provenance System
======================================

Main entry point for the DICOM integrity verification system.
"""

import argparse
import logging
import sys
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


def run_sender(args):
    """Run sender integrity agent."""
    from src.baseline.sender_agent import SenderIntegrityAgent, SenderConfig
    
    config = SenderConfig(
        source_ae=args.ae_title,
        dest_ae=args.dest_ae,
        dest_host=args.dest_host,
        dest_port=args.dest_port,
        manifest_storage_path=args.manifest_path,
    )
    
    agent = SenderIntegrityAgent(config)
    
    # Process files
    file_paths = []
    for path in args.input:
        p = Path(path)
        if p.is_dir():
            file_paths.extend(p.glob("**/*.dcm"))
        else:
            file_paths.append(p)
    
    result = agent.process_batch([str(f) for f in file_paths])
    
    logger.info(f"Processed {result['total_files']} files")
    logger.info(f"Manifest ID: {result['manifest_id']}")


def run_receiver(args):
    """Run receiver integrity agent."""
    from src.baseline.receiver_agent import ReceiverIntegrityAgent, ReceiverConfig
    
    config = ReceiverConfig(
        ae_title=args.ae_title,
        listen_port=args.port,
        manifest_storage_path=args.manifest_path,
        quarantine_path=args.quarantine_path,
    )
    
    agent = ReceiverIntegrityAgent(config)
    
    logger.info(f"Starting receiver on port {args.port}")
    agent.start()


def run_verify(args):
    """Verify file integrity."""
    from src.core.dicom_handler import DicomHandler
    from src.baseline.manifest_service import ManifestService
    
    handler = DicomHandler()
    manifest_service = ManifestService(storage_path=args.manifest_path)
    
    file_path = Path(args.file)
    
    if args.manifest_id:
        # Verify against manifest
        manifest = manifest_service.load_manifest(args.manifest_id)
        if not manifest:
            logger.error(f"Manifest not found: {args.manifest_id}")
            return
        
        result = handler.verify_against_manifest(file_path, manifest)
        
        if result["is_valid"]:
            logger.info("✓ File integrity VERIFIED")
        else:
            logger.error("✗ File integrity FAILED")
            logger.error(f"  Expected: {result['expected_hash'][:32]}...")
            logger.error(f"  Computed: {result['computed_hash'][:32]}...")
    else:
        # Just compute hash
        result = handler.compute_file_hash(file_path)
        logger.info(f"File: {file_path}")
        logger.info(f"Algorithm: {result.algorithm}")
        logger.info(f"Hash: {result.digest_hex}")


def run_sign(args):
    """Sign a DICOM file with digital signature."""
    from src.hardened.pki_manager import PKIManager
    from src.hardened.digital_signature import DigitalSignatureService
    
    pki = PKIManager(cert_store_path=args.cert_dir)
    
    service = DigitalSignatureService(
        pki_manager=pki,
        cert_path=args.cert,
        key_path=args.key,
    )
    
    file_path = Path(args.file)
    output_path = Path(args.output) if args.output else file_path.with_suffix(".signed.dcm")
    
    result = service.sign_file(file_path, output_path)
    
    if result["success"]:
        logger.info(f"✓ File signed successfully: {output_path}")
        logger.info(f"  Signature UID: {result['signature_uid']}")
    else:
        logger.error(f"✗ Signing failed: {result.get('error')}")


def run_verify_signature(args):
    """Verify DICOM digital signature."""
    from src.hardened.signature_verifier import SignatureVerifier
    
    verifier = SignatureVerifier(ca_cert_path=args.ca_cert)
    
    result = verifier.verify_file(args.file)
    
    if result.is_valid:
        logger.info("✓ Digital signature VERIFIED")
        logger.info(f"  Signatures found: {result.signature_count}")
        if result.signer_info:
            logger.info(f"  Signed by: {result.signer_info.get('subject', 'Unknown')}")
        if result.signature_datetime:
            logger.info(f"  Signed at: {result.signature_datetime}")
    else:
        logger.error("✗ Digital signature FAILED")
        if result.error:
            logger.error(f"  Error: {result.error}")


def run_api(args):
    """Run REST API server."""
    try:
        import uvicorn
        from src.api.rest_api import create_app
    except ImportError:
        logger.error("FastAPI and uvicorn are required. Install with: pip install fastapi uvicorn")
        return
    
    app = create_app(
        storage_path=args.storage_path,
        manifest_path=args.manifest_path,
        audit_db_path=args.audit_db,
    )
    
    logger.info(f"Starting API server on {args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="DICOM Integrity and Provenance System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # Sender command
    sender_parser = subparsers.add_parser("sender", help="Run sender integrity agent")
    sender_parser.add_argument("--ae-title", default="SENDER_AE", help="AE title")
    sender_parser.add_argument("--dest-ae", required=True, help="Destination AE title")
    sender_parser.add_argument("--dest-host", required=True, help="Destination host")
    sender_parser.add_argument("--dest-port", type=int, default=11112, help="Destination port")
    sender_parser.add_argument("--manifest-path", default="./manifests", help="Manifest storage path")
    sender_parser.add_argument("input", nargs="+", help="Input files or directories")
    
    # Receiver command
    receiver_parser = subparsers.add_parser("receiver", help="Run receiver integrity agent")
    receiver_parser.add_argument("--ae-title", default="RECEIVER_AE", help="AE title")
    receiver_parser.add_argument("--port", type=int, default=11112, help="Listen port")
    receiver_parser.add_argument("--manifest-path", default="./manifests", help="Manifest storage path")
    receiver_parser.add_argument("--quarantine-path", default="./quarantine", help="Quarantine path")
    
    # Verify command
    verify_parser = subparsers.add_parser("verify", help="Verify file integrity")
    verify_parser.add_argument("file", help="File to verify")
    verify_parser.add_argument("--manifest-id", help="Manifest ID for verification")
    verify_parser.add_argument("--manifest-path", default="./manifests", help="Manifest storage path")
    
    # Sign command
    sign_parser = subparsers.add_parser("sign", help="Sign DICOM file")
    sign_parser.add_argument("file", help="File to sign")
    sign_parser.add_argument("--cert", required=True, help="Signing certificate")
    sign_parser.add_argument("--key", required=True, help="Private key")
    sign_parser.add_argument("--cert-dir", default="./pki", help="Certificate store directory")
    sign_parser.add_argument("--output", help="Output file path")
    
    # Verify signature command
    verify_sig_parser = subparsers.add_parser("verify-signature", help="Verify digital signature")
    verify_sig_parser.add_argument("file", help="Signed file to verify")
    verify_sig_parser.add_argument("--ca-cert", help="CA certificate for chain validation")
    
    # API command
    api_parser = subparsers.add_parser("api", help="Run REST API server")
    api_parser.add_argument("--host", default="0.0.0.0", help="Host to bind")
    api_parser.add_argument("--port", type=int, default=8000, help="Port to bind")
    api_parser.add_argument("--storage-path", default="./data", help="Storage path")
    api_parser.add_argument("--manifest-path", default="./manifests", help="Manifest path")
    api_parser.add_argument("--audit-db", default="./audit.db", help="Audit database path")
    
    args = parser.parse_args()
    
    if args.command == "sender":
        run_sender(args)
    elif args.command == "receiver":
        run_receiver(args)
    elif args.command == "verify":
        run_verify(args)
    elif args.command == "sign":
        run_sign(args)
    elif args.command == "verify-signature":
        run_verify_signature(args)
    elif args.command == "api":
        run_api(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
