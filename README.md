# DICOM Integrity & Provenance System

## Problem Statement
Ensure end-to-end integrity and provenance of DICOM instances (CT/MR) exchanged across heterogeneous systems (modalities → gateways → PACS/VNA → viewers) so that any unauthorized tampering—of headers or pixel data—is detected (and optionally cryptographically prevented), while remaining compliant with healthcare security profiles and without disrupting existing DICOM/DICOMweb workflows.

## Success Criteria
- **Tamper-evidence**: Receiver can prove an SOP Instance is byte-for-byte intact or detect exactly what changed
- **Standards-aligned**: Uses DICOM PS3.15 secure use/transport/digital-signature profiles; TLS in transit; auditable events via IHE ATNA
- **Interoperable**: Works for DIMSE C-STORE and DICOMweb STOW-RS/WADO-RS paths
- **Operations-friendly**: Scales to high-volume studies; produces audit trails; integrates with existing PACS/VNA

## Architecture Options

### A. Baseline (Quick Deployment)
- Checksum Manifest + TLS + ATNA audit
- SHA-256/SHA-512 hash per DICOM object
- Out-of-band manifest storage (WORM/immutable)

### B. Hardened (Production-Grade)
- In-band DICOM Digital Signatures + PKI + RFC-3161 Timestamp
- Digital Signatures Sequence (FFFA,FFFA)
- Certificate chain verification

## Project Structure
```
dicom_integrity/
├── src/
│   ├── core/
│   │   ├── hash_engine.py          # SHA-256/512 hash computation
│   │   ├── dicom_handler.py        # DICOM file operations
│   │   └── scope_selector.py       # Full-file vs pixel-data scope
│   ├── baseline/
│   │   ├── manifest_service.py     # JSON manifest management
│   │   ├── sender_agent.py         # Sender integrity agent
│   │   ├── receiver_agent.py       # Receiver integrity agent
│   │   └── worm_storage.py         # Immutable storage interface
│   ├── hardened/
│   │   ├── digital_signature.py    # DICOM Digital Signatures
│   │   ├── pki_manager.py          # PKI/certificate management
│   │   ├── timestamp_service.py    # RFC-3161 timestamping
│   │   └── signature_verifier.py   # Signature validation
│   ├── transport/
│   │   ├── dimse_handler.py        # DIMSE C-STORE over TLS
│   │   ├── dicomweb_handler.py     # STOW-RS/WADO-RS
│   │   └── tls_config.py           # TLS configuration
│   ├── audit/
│   │   ├── atna_logger.py          # IHE ATNA audit logging
│   │   └── audit_repository.py     # Audit record repository
│   └── api/
│       ├── rest_api.py             # REST API endpoints
│       └── webhook_handler.py      # Alert webhooks
├── config/
│   ├── settings.yaml               # Configuration file
│   └── logging.yaml                # Logging configuration
├── tests/
│   ├── test_hash_engine.py
│   ├── test_manifest.py
│   └── test_signatures.py
├── scripts/
│   ├── setup_pki.py                # PKI setup script
│   └── generate_test_data.py       # Test data generator
├── requirements.txt
└── README.md
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run baseline verification
python -m src.baseline.sender_agent --input /path/to/dicom
python -m src.baseline.receiver_agent --study-uid <uid>

# Run hardened verification
python -m src.hardened.digital_signature --sign /path/to/dicom
python -m src.hardened.signature_verifier --verify /path/to/dicom
```

## Configuration
See `config/settings.yaml` for all configuration options.

## Compliance
- HIPAA: 45 CFR §164.312(c), (e)
- DICOM PS3.15 Secure Transport/Digital Signatures
- IHE ATNA Profile
- ISO 27799 Healthcare ISMS
