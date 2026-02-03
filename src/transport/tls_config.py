"""
TLS Configuration Module
========================

Provides TLS configuration for secure DICOM transport.
Follows DICOM PS3.15 secure transport profiles and BCP 195.

References:
- DICOM PS3.15: Security and System Management Profiles
- RFC 7525 (BCP 195): TLS Recommendations
"""

import ssl
import logging
from pathlib import Path
from typing import Optional, Union, List
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class TLSVersion(Enum):
    """Supported TLS versions."""
    TLS_1_2 = ssl.TLSVersion.TLSv1_2
    TLS_1_3 = ssl.TLSVersion.TLSv1_3


@dataclass
class TLSConfig:
    """
    TLS configuration for DICOM secure transport.
    
    Follows DICOM PS3.15 Basic TLS Secure Transport Connection Profile
    and BCP 195 recommendations.
    """
    # Certificate paths
    cert_file: Optional[str] = None
    key_file: Optional[str] = None
    ca_cert_file: Optional[str] = None
    
    # TLS options
    minimum_version: TLSVersion = TLSVersion.TLS_1_2
    verify_mode: ssl.VerifyMode = ssl.CERT_REQUIRED
    check_hostname: bool = True
    
    # Cipher suites (BCP 195 compliant)
    ciphersuites: Optional[List[str]] = None
    
    # Client auth
    require_client_cert: bool = False
    
    # Key password
    key_password: Optional[str] = None
    
    def __post_init__(self):
        # Default cipher suites per BCP 195
        if self.ciphersuites is None:
            self.ciphersuites = [
                # TLS 1.3 suites
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256",
                # TLS 1.2 suites
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
            ]


def create_tls_context(
    config: TLSConfig,
    server_side: bool = False,
) -> ssl.SSLContext:
    """
    Create SSL context from TLS configuration.
    
    Args:
        config: TLS configuration
        server_side: Whether this is for a server
        
    Returns:
        Configured SSLContext
    """
    # Create context
    if server_side:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    
    # Set minimum version
    context.minimum_version = config.minimum_version.value
    
    # Set cipher suites
    if config.ciphersuites:
        # TLS 1.3 ciphers
        tls13_ciphers = [c for c in config.ciphersuites if c.startswith("TLS_")]
        if tls13_ciphers:
            context.set_ciphersuites(":".join(tls13_ciphers))
        
        # TLS 1.2 ciphers
        tls12_ciphers = [c for c in config.ciphersuites if not c.startswith("TLS_")]
        if tls12_ciphers:
            context.set_ciphers(":".join(tls12_ciphers))
    
    # Load certificates
    if config.cert_file and config.key_file:
        context.load_cert_chain(
            certfile=config.cert_file,
            keyfile=config.key_file,
            password=config.key_password,
        )
        logger.debug(f"Loaded certificate chain: {config.cert_file}")
    
    # Load CA certificates
    if config.ca_cert_file:
        context.load_verify_locations(cafile=config.ca_cert_file)
        logger.debug(f"Loaded CA certificates: {config.ca_cert_file}")
    else:
        # Load system default CA certificates
        context.load_default_certs()
    
    # Verification settings
    context.verify_mode = config.verify_mode
    context.check_hostname = config.check_hostname
    
    # Client certificate requirement (for servers)
    if server_side and config.require_client_cert:
        context.verify_mode = ssl.CERT_REQUIRED
    
    logger.info(
        f"Created TLS context: version>={config.minimum_version.name}, "
        f"verify={config.verify_mode.name}"
    )
    
    return context


def create_dicom_tls_context(
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    ca_cert_file: Optional[str] = None,
    server_side: bool = False,
) -> ssl.SSLContext:
    """
    Convenience function to create DICOM-compliant TLS context.
    
    Args:
        cert_file: Path to certificate file
        key_file: Path to key file
        ca_cert_file: Path to CA certificate file
        server_side: Whether this is for a server
        
    Returns:
        Configured SSLContext
    """
    config = TLSConfig(
        cert_file=cert_file,
        key_file=key_file,
        ca_cert_file=ca_cert_file,
    )
    
    return create_tls_context(config, server_side=server_side)
