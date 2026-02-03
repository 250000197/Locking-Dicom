#!/usr/bin/env python
"""
PKI Setup Script
================

Sets up the PKI infrastructure for DICOM digital signatures.
"""

import argparse
import logging
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.hardened.pki_manager import PKIManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


def setup_pki(args):
    """Set up PKI infrastructure."""
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    logger.info(f"Setting up PKI in: {output_dir}")
    
    pki_manager = PKIManager(cert_store_path=str(output_dir))
    
    if args.mode == "test":
        # Generate test PKI for development
        logger.info("Generating TEST PKI (not for production!)")
        
        result = pki_manager.generate_test_pki(
            organization=args.organization,
            common_name=args.common_name,
            validity_days=args.validity_days,
        )
        
        logger.info("Test PKI generated successfully:")
        logger.info(f"  CA Certificate: {result['ca_cert']}")
        logger.info(f"  Signing Certificate: {result['signing_cert']}")
        logger.info(f"  Signing Key: {result['signing_key']}")
        
        # Print certificate info
        ca_info = pki_manager.get_certificate_info(result["ca_cert"])
        logger.info(f"\nCA Certificate Info:")
        logger.info(f"  Subject: {ca_info.subject}")
        logger.info(f"  Valid until: {ca_info.not_after}")
        logger.info(f"  Fingerprint: {ca_info.fingerprint_sha256[:32]}...")
        
        signing_info = pki_manager.get_certificate_info(result["signing_cert"])
        logger.info(f"\nSigning Certificate Info:")
        logger.info(f"  Subject: {signing_info.subject}")
        logger.info(f"  Valid until: {signing_info.not_after}")
        logger.info(f"  Fingerprint: {signing_info.fingerprint_sha256[:32]}...")
        
        return result
        
    elif args.mode == "csr":
        # Generate Certificate Signing Request
        logger.info("Generating Certificate Signing Request (CSR)")
        
        csr_path, key_path = pki_manager.generate_csr(
            common_name=args.common_name,
            organization=args.organization,
            country=args.country or "US",
            state=args.state or "",
            locality=args.locality or "",
        )
        
        logger.info(f"CSR generated: {csr_path}")
        logger.info(f"Private key: {key_path}")
        logger.info("\nSubmit the CSR to your Certificate Authority for signing.")
        
        return {"csr": csr_path, "key": key_path}
        
    else:
        logger.error(f"Unknown mode: {args.mode}")
        return None


def verify_pki(args):
    """Verify PKI setup."""
    pki_manager = PKIManager(cert_store_path=args.cert_dir)
    
    # Load and verify certificate
    if args.cert:
        logger.info(f"Verifying certificate: {args.cert}")
        
        info = pki_manager.get_certificate_info(args.cert)
        
        print(f"\nCertificate Information:")
        print(f"  Subject: {info.subject}")
        print(f"  Issuer: {info.issuer}")
        print(f"  Serial Number: {info.serial_number}")
        print(f"  Valid From: {info.not_before}")
        print(f"  Valid Until: {info.not_after}")
        print(f"  Days Until Expiry: {info.days_until_expiry}")
        print(f"  Is Expired: {info.is_expired}")
        print(f"  SHA-256 Fingerprint: {info.fingerprint_sha256}")
        
        if info.key_usage:
            print(f"  Key Usage: {info.key_usage}")
        
        # Verify chain if CA provided
        if args.ca_cert:
            is_valid = pki_manager.validate_certificate_chain(
                cert_path=args.cert,
                ca_cert_path=args.ca_cert,
            )
            print(f"\nChain Validation: {'VALID' if is_valid else 'INVALID'}")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="DICOM Integrity PKI Setup Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate test PKI for development
  python setup_pki.py setup --mode test --output-dir ./pki --organization "Test Hospital"
  
  # Generate CSR for production
  python setup_pki.py setup --mode csr --output-dir ./pki --organization "Real Hospital" --common-name "DICOM Signing"
  
  # Verify a certificate
  python setup_pki.py verify --cert ./pki/signing_cert.pem --ca-cert ./pki/ca_cert.pem
        """
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # Setup command
    setup_parser = subparsers.add_parser("setup", help="Set up PKI infrastructure")
    setup_parser.add_argument(
        "--mode",
        choices=["test", "csr"],
        default="test",
        help="PKI setup mode: 'test' for development, 'csr' for production"
    )
    setup_parser.add_argument(
        "--output-dir",
        default="./pki",
        help="Output directory for PKI files"
    )
    setup_parser.add_argument(
        "--organization",
        default="DICOM Integrity Service",
        help="Organization name"
    )
    setup_parser.add_argument(
        "--common-name",
        default="DICOM Signing Certificate",
        help="Common name for certificate"
    )
    setup_parser.add_argument(
        "--validity-days",
        type=int,
        default=365,
        help="Certificate validity in days"
    )
    setup_parser.add_argument(
        "--country",
        help="Country code (for CSR)"
    )
    setup_parser.add_argument(
        "--state",
        help="State/Province (for CSR)"
    )
    setup_parser.add_argument(
        "--locality",
        help="Locality/City (for CSR)"
    )
    
    # Verify command
    verify_parser = subparsers.add_parser("verify", help="Verify PKI setup")
    verify_parser.add_argument(
        "--cert",
        required=True,
        help="Certificate file to verify"
    )
    verify_parser.add_argument(
        "--ca-cert",
        help="CA certificate for chain validation"
    )
    verify_parser.add_argument(
        "--cert-dir",
        default="./pki",
        help="Certificate store directory"
    )
    
    args = parser.parse_args()
    
    if args.command == "setup":
        setup_pki(args)
    elif args.command == "verify":
        verify_pki(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
